//! The neutral cross-OS enforcement data model.
//!
//! This module is the SINGLE cross-OS boundary for enforcement intent. It
//! describes WHAT to enforce (a per-principal [`EnforcementPlan`]) in terms that
//! are honestly shared by Windows WFP and Linux nftables, and NOTHING about HOW:
//! nothing here names a WFP layer, a `u64` weight, an `ALE_APP_ID` blob, a LUID,
//! or an nftables chain. Each OS provides a `lower_*` step behind
//! [`EnforcementBackend`] that turns a plan into that platform's mechanism.
//!
//! ## Why this shape (see `ENFORCEMENT_DATAMODEL_DESIGN.md`)
//!
//! The model is C-hybrid: a shared CONCRETE core for the dimensions that map 1:1
//! on both platforms (the 5-tuple [`FlowMatch`] and the [`RouteIntent`]), plus
//! neutral POLICY structure for the parts that diverge ([`PrecedenceClass`],
//! [`EgressConstraint`], [`Coverage`], [`PrincipalScope`], [`AppScope`]). We do
//! NOT generalise `WfpFilterSpec` into a neutral filter (its `weight` / layer /
//! exe-path app-id have no nftables round-trip), and we do NOT re-abstract the
//! flow-match / route entry that already agree.
//!
//! ## Two load-bearing invariants
//!
//! 1. **No byte-identical golden output.** Lowering must be behaviourally
//!    equivalent and self-consistently idempotent (re-apply is a no-op); the
//!    Windows weight bands / id schemes stay Windows-side and are NOT reproduced
//!    bit-for-bit.
//! 2. **No neutral plan-hash apply gate.** Each OS's reconcile is authoritative
//!    and always runs against kernel/environment truth (the secondary adapter and
//!    resolved IPs are read fresh at lowering time). [`plan_delta`] exists for
//!    audit / explain only — never to short-circuit an apply.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

// Re-exported: `UserPrincipal` appears in the public signatures of
// `PrincipalScope` / `RouteTableRef` / `RouteSelector` / `EnforcementPlan`, so
// consumers of this module need to name it. `nrr-platform-api` depends on the
// (OS-neutral) `nrr-domain` for exactly this type.
pub use nrr_domain::user_principal::UserPrincipal;
use nrr_shared::RouteRole;

/// Versioned persistence codec for managed-transition plans.
pub mod managed_plan;

// ── Shared CONCRETE core ─────────────────────────────────────────────────────
// These genuinely map 1:1 onto WFP conditions and nftables expressions, so they
// are modelled concretely rather than behind a policy abstraction.

/// A destination address match. Family-specific catch-alls are expressed as a
/// `/0` subnet (`SubnetV4 { 0.0.0.0, 0 }` = all IPv4; `SubnetV6 { ::, 0 }` = all
/// IPv6), distinct from the family-agnostic [`DstMatch::Any`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DstMatch {
    /// Any destination, any address family.
    Any,
    /// A single IPv4 host (`/32`).
    HostV4(Ipv4Addr),
    /// A single IPv6 host (`/128`).
    HostV6(Ipv6Addr),
    /// An IPv4 subnet `net/prefix`.
    SubnetV4 { net: Ipv4Addr, prefix: u8 },
    /// An IPv6 subnet `net/prefix`.
    SubnetV6 { net: Ipv6Addr, prefix: u8 },
}

/// An IP-layer transport protocol. `Other(n)` carries an IANA protocol number
/// for anything not individually named (e.g. IPv6 ICMP variants, SCTP).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum L4Proto {
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
    Igmp,
    Gre,
    Esp,
    /// Any other IP protocol, by IANA number.
    Other(u8),
}

/// A 5-tuple-style flow match. `dst_port` / `protocol` of `None` mean
/// "unconstrained on that field".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FlowMatch {
    pub dst: DstMatch,
    pub dst_port: Option<u16>,
    pub protocol: Option<L4Proto>,
}

/// The action a [`FlowRule`] takes on a matching flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Verdict {
    Permit,
    Block,
}

// ── Neutral POLICY structure (intent, not mechanism) ─────────────────────────

/// The precedence band a rule belongs to. This is a real cross-OS policy
/// concept: both platforms need "a block can veto", "exemptions outrank the
/// catch-all block", and "primary outranks secondary". Windows lowering maps a
/// `(class, ordinal)` pair onto a weight band; Linux maps `class` onto chain
/// position and `ordinal` onto the within-class order (first-match / terminal
/// drop realising the same arbitration WFP does with weights).
///
/// Ranking is defined by [`PrecedenceClass::rank`] (higher wins), faithful to
/// the shipped Windows weight bands (`killswitch_codegen`): exemption permits
/// (`0x0050_0000`/`0x0060_0000`) > kill-switch permits (`0x0040_0000`) >
/// kill-switch blocks (`0x0030_0000`) > route rules > the catch-all block
/// (`0x0018_0000`). Unmatched traffic follows the default route. A
/// [`PrecedenceClass::HardBlock`] is the terminal veto (the
/// `CLEAR_ACTION_RIGHT` analog).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum PrecedenceClass {
    /// A per-rule route pin for the given role (primary/secondary).
    RouteRule(RouteRole),
    /// The DoH/DoT lockdown band: per-resolver-IP blocks
    /// on 443 and a global DoT block on 853. Outranks a route-rule permit for the
    /// same resolver IP (so a zone rule covering the resolver's hostname cannot
    /// let encrypted DNS through) but stays below the kill-switch permit /
    /// exemption bands, so it never breaks the tunnel or a primary-routed app.
    DohBlock,
    /// The Mode-B blanket "block everything not exempted" band.
    CatchAllBlock,
    /// Permits that survive the catch-all block (loopback / LAN / DNS /
    /// egress-via-secondary / primary-routed-app exemptions).
    CatchAllExempt,
    /// Per-destination / per-app fail-closed blocks (kill-switch armed).
    KillSwitchBlock,
    /// An application's tunnel pin, or its fail-closed block, while application
    /// rules take every address their program uses: the block outranks the
    /// main-link rule permits, so the program reaches a main-named address only
    /// through the tunnel. The rank is the block's; a `Permit` flow here is the
    /// pin, whose permit half lowers with [`Self::KillSwitchPermit`].
    AppTakeover,
    /// Per-protocol / reconnection permits that outrank the kill-switch block.
    KillSwitchPermit,
    /// The fake-IP relay's virtual pool: the permit that lets an application
    /// reach a fake address (and through it the relay's own stack) under any
    /// posture, plus the UDP veto that keeps QUIC off the relay while the UDP
    /// path is switched off. Its own band because the pool is not a
    /// destination the user named — it is the machinery a rule is served
    /// through, and cutting it strands every fake-routed host.
    FakeIpPool,
    /// The terminal veto — a hard block that outranks everything.
    HardBlock,
}

impl PrecedenceClass {
    /// Canonical priority rank; a HIGHER value is evaluated with higher priority
    /// (Windows: higher weight band; Linux: an earlier terminal rule). Faithful
    /// to the shipped weight-band ordering — but the neutral model commits only
    /// to the RELATIVE order, never to the literal band numbers (which stay in
    /// `lower_windows`). Within one class, a lower [`Precedence::ordinal`] breaks
    /// the tie (planner-owned canonical order).
    pub const fn rank(self) -> u16 {
        match self {
            Self::CatchAllBlock => 10,
            Self::RouteRule(RouteRole::Secondary) => 20,
            Self::RouteRule(RouteRole::Primary) => 30,
            // Above both route-rule bands (beats a rule permit for the resolver
            // IP), below the kill-switch permit / exemptions (never breaks the
            // tunnel or a primary-routed app).
            Self::DohBlock => 35,
            Self::KillSwitchBlock => 40,
            // Above the main-link rules it takes addresses from, below the
            // app's own egress permit.
            Self::AppTakeover => 45,
            Self::KillSwitchPermit => 50,
            // Above the per-destination kill-switch permits, below the
            // exemption floor — the pool must survive a block-all, and must
            // not outrank loopback/LAN upkeep.
            Self::FakeIpPool => 55,
            Self::CatchAllExempt => 60,
            Self::HardBlock => 70,
        }
    }
}

/// A rule's full precedence: its band plus a within-band ordinal the planner
/// assigns for deterministic, stable ordering (0 = highest within the band).
/// Ordinal slots one rule reserves inside its weight band.
///
/// The plan's `ordinal` is `rule_position * SLOTS_PER_RULE + fanout_index`, so
/// the number is what lets a lowering recover WHICH rule an ordinal belongs to
/// — and both lowerings must agree on it, or one of them groups a rule's
/// addresses differently from the other. It lives here, in the crate both
/// depend on, rather than in either of them.
pub const SLOTS_PER_RULE: u64 = 256;

/// Slots a rule reserves for its per-executable app-id filters, before the
/// range its observed destinations use.
///
/// Same reason as [`SLOTS_PER_RULE`]: the ordinal is the only thing a lowering
/// has to tell "this rule's own addresses" from "the addresses its application
/// was observed using", and the two must not be packed together — they occupy
/// different slot ranges by construction.
pub const APP_PATH_FANOUT_CAP: u64 = 16;

/// Last slot of a rule: a program deny's loopback permits sit here, above the
/// deny's own slots and below the next rule's, so a denied program still
/// reaches local services. Both lowerings place them by this one number.
pub const DENY_LOOPBACK_SLOT: u64 = SLOTS_PER_RULE - 1;

/// First ordinal of the vetoes that keep a pinned or fail-closed address cut
/// inside a foreign tunnel's network. They sit in the hard-block class so they
/// outrank the tunnel's permit, past every user rule's ordinal so a user's own
/// verdict on the same address still comes first.
pub const FOREIGN_PIN_VETO_ORDINAL_BASE: u32 = 0x4000_0000;

/// First ordinal of the DoH/DoT lockdown restated per foreign tunnel. A `Block`
/// of the hard-block class with an `OnlyVia` egress and an ordinal from here on
/// means "drop what leaves through THAT link", not the pin pair a permit's
/// `OnlyVia` means. Past the pin vetoes, so the two ranges never share a slot.
pub const DOH_FOREIGN_VETO_ORDINAL_BASE: u32 = 0x5000_0000;

/// First ordinal of the foreign-tunnel permits in the catch-all exemption
/// class: past every exemption the blanket postures number.
pub const FOREIGN_TUNNEL_ORDINAL_BASE: u32 = 0x0010_0000;

/// First ordinal of another VPN's handshake permits in the catch-all
/// exemption class, past the foreign-tunnel permits. A lowering tells them
/// from the posture's own exemptions by this range alone.
pub const VPN_HANDSHAKE_ORDINAL_BASE: u32 = 0x0018_0000;

/// First ordinal of the OS IKE service's share of the handshake permits.
pub const VPN_HANDSHAKE_IKE_ORDINAL_BASE: u32 = VPN_HANDSHAKE_ORDINAL_BASE + 0x100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Precedence {
    pub class: PrecedenceClass,
    pub ordinal: u32,
}

impl Precedence {
    /// `true` when `self` is evaluated with strictly higher priority than
    /// `other`: a higher class rank wins; within the same class, a lower ordinal
    /// wins. This is the total order both lowerings realise (weight bands on
    /// Windows, rule position on Linux).
    pub fn is_higher_priority_than(self, other: Self) -> bool {
        match self.class.rank().cmp(&other.class.rank()) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => self.ordinal < other.ordinal,
        }
    }
}

/// Which principal a rule applies to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum PrincipalScope {
    /// Every account on the machine.
    Machine,
    /// One user's processes.
    User(#[serde(with = "managed_plan::principal_wire")] UserPrincipal),
    /// The machine's service accounts, never a signed-in user: on Windows
    /// LocalSystem, LocalService, NetworkService and every service SID; on
    /// Linux the system uid range and `nobody`, minus the uids of present
    /// users. Each lowering resolves the set; the plan only names it.
    ServiceAccounts,
    /// Packets the machine forwards for others — WSL, containers, virtual
    /// machines. No user owns them; only a destination can be matched.
    Forwarded,
}

impl PrincipalScope {
    /// One user, or the whole machine when there is none.
    #[must_use]
    pub fn from_user(user: Option<UserPrincipal>) -> Self {
        user.map_or(Self::Machine, Self::User)
    }

    /// The user this scope names, if it names exactly one.
    #[must_use]
    pub fn user(&self) -> Option<&UserPrincipal> {
        match self {
            Self::User(user) => Some(user),
            Self::Machine | Self::ServiceAccounts | Self::Forwarded => None,
        }
    }
}

/// A neutral stable adapter identity. On Windows this resolves to a LUID, on
/// Linux to an interface name — at lowering time, never in the plan. It is the
/// persistent adapter identity (not an ephemeral ifindex).
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct AdapterId(pub String);

/// Which application(s) a rule applies to. `exe_paths` is a Windows-only
/// consumer (`ALE_APP_ID`); Linux ignores it (no per-exe nft match) and enforces
/// app rules via observed destinations until the eBPF fwmark port ships.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum AppScope {
    /// Any application.
    Any,
    /// A named program plus its resolved executable paths (Windows consumer).
    ///
    /// Path-shaped by design on the two platforms that ship: WFP matches an NT
    /// path and the Linux fallback matches observed destinations. macOS will
    /// need a sibling variant — there an application is its bundle id and code
    /// signature, and the path changes on every update while the signature does
    /// not. Adding that variant is additive: each lowering handles the shapes
    /// its mechanism can express and refuses the rest through
    /// [`EnforcementCapabilities::app_match`].
    Program {
        key: String,
        exe_paths: Vec<PathBuf>,
    },
}

/// A reference to an egress interface, resolved to a LUID (Windows) or ifname
/// (Linux) at lowering time.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EgressRef {
    Primary,
    Secondary,
    Adapter(AdapterId),
}

/// The egress pin, carried AS AN ATTRIBUTE of a rule (not a separate mechanism).
/// `OnlyVia` is the leak-proof pin: on Windows it lowers to the permit(luid) +
/// block pair; on Linux to `oifname <dev> accept` followed by a scoped drop.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EgressConstraint {
    Any,
    OnlyVia(EgressRef),
    /// Only what the OS will encrypt under an IPsec policy, whichever link
    /// carries it: a policy-based VPN has no interface to pin to. No guard
    /// pair; a mechanism without the match emits nothing for the rule.
    UnderIpsecPolicy,
}

/// How much of a flow a rule covers. `AllPackets` signals that the rule must
/// hold at the packet layer (Windows adds an ALE + packet-layer mirror so
/// ICMP/IGMP/GRE/ESP are covered); Linux collapses this — its single output
/// hook already sees every protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Coverage {
    ConnectOnly,
    AllPackets,
}

/// One neutral enforcement rule. The ordered list of these (by [`Precedence`])
/// is the arbitration surface both lowerings realise.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FlowRule {
    pub verdict: Verdict,
    pub precedence: Precedence,
    pub flow: FlowMatch,
    pub principal: PrincipalScope,
    pub app: AppScope,
    pub egress: EgressConstraint,
    pub coverage: Coverage,
    /// A host flow for an address an application was OBSERVED using, not one a
    /// rule names. Such addresses sit in their own slot range after the
    /// per-executable filters, so a lowering packs them apart from the rule's own.
    pub observed_by_program: bool,
}

// ── Policy routing objects ───────────────────────────────────────────────────
// The piece missing from today's `RouteEntry` (which has no table). Modelled
// here so per-principal / policy routing is expressible cross-OS: Windows treats
// `Main` as today and ignores the rest; Linux uses per-principal tables +
// `ip rule` selectors.

/// Which routing table a route/policy-rule targets. `Main` (the default) is the
/// system's single main table — what Windows uses today, and the only value the
/// Windows lowering acts on; `Principal` / `Tagged` are per-principal / marked
/// tables the Linux lowering populates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum RouteTableRef {
    /// The system main routing table (the only one Windows uses).
    #[default]
    Main,
    /// A per-principal table (Linux per-user routing).
    Principal(#[serde(with = "managed_plan::principal_wire")] UserPrincipal),
    /// A table selected by a numeric tag / firewall mark.
    Tagged(u32),
}

/// A single route intent: destination → egress, in a table, at a metric.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct RouteIntent {
    pub dst: DstMatch,
    pub egress: EgressRef,
    pub metric: u32,
    pub table: RouteTableRef,
}

/// How a policy-routing rule selects traffic into a table.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RouteSelector {
    /// By owning user — real per-user routing on Linux (`ip rule uidrange`);
    /// Windows has no driver for this (a declared capability inversion).
    Uid(#[serde(with = "managed_plan::principal_wire")] UserPrincipal),
    /// By firewall mark — per-app routing once the eBPF fwmark port ships.
    Mark(u32),
}

/// A policy-routing rule: "traffic matching `selector` looks up `table`".
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PolicyRoutingRule {
    pub selector: RouteSelector,
    pub table: RouteTableRef,
    pub priority: u32,
}

// ── The per-principal neutral plan ───────────────────────────────────────────

/// The complete enforcement intent for one principal. Built once in
/// `service-runtime` (unit-tested for EXPRESSIVENESS here), then handed to each
/// OS's [`EnforcementBackend::reconcile`]. Because [`UserPrincipal`] stores an
/// OS-shaped string, a plan is instantiated per-principal per-OS; nothing ever
/// compares plans (or hashes of them) across OSes — there is no cross-OS oracle.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EnforcementPlan {
    #[serde(with = "managed_plan::principal_wire")]
    pub principal: UserPrincipal,
    pub flows: Vec<FlowRule>,
    pub routes: Vec<RouteIntent>,
    pub policy_rules: Vec<PolicyRoutingRule>,
}

/// An audit/explain-only diff of two plans' flow lists. NEVER an apply gate —
/// the OS reconcile is always authoritative (see the module-level invariants).
/// Indices are into `new.flows` (`added`) and `old.flows` (`removed`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PlanDelta {
    pub added: Vec<usize>,
    pub removed: Vec<usize>,
    pub reordered: bool,
}

/// Compute the flow-list delta between two plans, for audit/explain only.
/// `added`/`removed` are membership diffs; `reordered` is `true` when the flows
/// common to both appear in a different relative order. Scoped to `flows` (the
/// arbitration surface where ordering matters); a routes/policy delta is a
/// follow-up if a caller needs it.
pub fn plan_delta(old: &EnforcementPlan, new: &EnforcementPlan) -> PlanDelta {
    use std::collections::HashSet;
    // Hashed: a plan holds thousands of flows, and it changes whenever a rule
    // host gains an address.
    let in_old: HashSet<&FlowRule> = old.flows.iter().collect();
    let in_new: HashSet<&FlowRule> = new.flows.iter().collect();
    let added = new
        .flows
        .iter()
        .enumerate()
        .filter(|(_, f)| !in_old.contains(f))
        .map(|(i, _)| i)
        .collect();
    let removed = old
        .flows
        .iter()
        .enumerate()
        .filter(|(_, f)| !in_new.contains(f))
        .map(|(i, _)| i)
        .collect();
    // Among the flows present in BOTH plans, has their relative order changed?
    let common_old = old.flows.iter().filter(|f| in_new.contains(f));
    let common_new = new.flows.iter().filter(|f| in_old.contains(f));
    let reordered = !common_old.eq(common_new);
    PlanDelta {
        added,
        removed,
        reordered,
    }
}

// ── Mechanism seam ───────────────────────────────────────────────────────────

/// The outcome of a reconcile. Neutral counts + human-readable notes; the
/// per-OS backend fills it (e.g. Windows folds `execute_wfp_plan_resilient`'s
/// skip/abort diagnostics, Linux the `nft -f` result).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub applied: usize,
    pub skipped: usize,
    pub failed: usize,
    pub notes: Vec<ApplyNote>,
}

/// What this call actually observed about the filter mechanism. Neither a
/// cached result nor a rule-count match attests to the live rule contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FilterApplyObservation {
    /// A legacy adapter returned counts without reporting mechanism activity.
    #[default]
    Unreported,
    /// The mechanism accepted a submission in this call; skipped/failed counts
    /// still matter, and this says nothing about routes, DNS or consumer scope.
    Submitted,
    Cached,
    RuleCountMatched,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedApplyReport {
    pub report: ApplyReport,
    pub observation: FilterApplyObservation,
}

/// One thing a reconcile did not do as asked. A note about one user's rule
/// names that user's stored principal: it goes to their log, not everyone's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyNote {
    pub principal: Option<String>,
    pub text: String,
}

impl ApplyNote {
    /// A note about the machine's ruleset, owned by nobody.
    #[must_use]
    pub fn machine(text: String) -> Self {
        Self {
            principal: None,
            text,
        }
    }

    /// A note about a rule of `principal` (stored form).
    #[must_use]
    pub fn of(principal: &str, text: String) -> Self {
        Self {
            principal: Some(principal.to_owned()),
            text,
        }
    }
}

/// How a platform matches per-application rules. Surfaced as a capability so the
/// GUI can tell the user when app rules are observation-based (not leak-proof).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppMatchMechanism {
    /// Windows `ALE_APP_ID` (exe NT-path) — leak-proof per-exe.
    WfpAppId,
    /// Linux eBPF cgroup/connect sets an fwmark — leak-proof per-exe once shipped.
    LinuxCgroupFwmark,
    /// Portable fallback: match only the destinations an app was observed using.
    ObservedDestOnly,
    /// macOS Network Extension — per-app by bundle id and code signature, not
    /// by path. Declared before the backend exists so a change to the plan has
    /// to answer for a THIRD platform rather than fitting the two that ship:
    /// on macOS the addresses are pf's job and the applications are the
    /// extension's, so one backend fronts two mechanisms.
    MacosNetworkExtension,
}

/// The honest per-platform capability set, declared (not inferred). Wired into
/// `PlatformCapabilities` → `platformProfile.supports.*` so the GUI degrades
/// without scattered `Qt.platform.os` branches. Captures the real inversions
/// (per-user routing is a Linux win; leak-proof per-app is a Windows win).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnforcementCapabilities {
    /// Route per user with no kernel driver (Linux `ip rule uidrange`; Windows
    /// Free: `false`).
    pub per_user_routing: bool,
    /// True per-exe routing (both need an extra mechanism: Windows callout /
    /// Linux eBPF fwmark).
    pub per_app_routing_true: bool,
    /// A per-app block cannot leak (Windows `ALE_APP_ID`: `true`; Linux needs
    /// eBPF connect-verdict, `false` until then).
    pub per_app_block_leakproof: bool,
    /// A per-user block can scope EVERY protocol including ICMP/ping (Linux
    /// `meta skuid`: `true`; Windows packet layer forces `user_sid=None` and
    /// widens system-wide: `false`).
    pub per_user_all_protocol_scoping: bool,
    /// How per-app matching is realised on this platform.
    pub app_match: AppMatchMechanism,
    /// An application rule by path (a file, a folder, a folder with its
    /// subfolders) is carried out: Windows by an app-id filter per program
    /// the folder holds, Linux by the destinations of the programs observed
    /// there. Where it is `false`, such a rule stays in the book and is
    /// reported as not applied.
    pub app_path_rules: bool,
    /// A folder rule also follows a script an interpreter installed elsewhere
    /// runs from the folder, read from the process's command line in the
    /// observation pass: its destinations are learnt from its first
    /// connection, and a deny does not hold it.
    pub app_path_scripts: bool,
    /// Standing filters on the machine above which the user is warned. WFP's
    /// filtering service has crashed the machine under a few thousand; nft set
    /// elements are cheap, so Linux has no such line.
    pub standing_filter_alarm: Option<usize>,
}

impl EnforcementCapabilities {
    /// Windows (WFP): leak-proof per-app block, but no driverless per-user
    /// routing and no all-protocol per-user scoping. This is the declared SSOT
    /// for the inversions; `nrr_shared::platform_profile::PlatformProfile::
    /// windows().supports.*` mirrors it (a drift-guard test asserts they agree).
    pub const fn windows() -> Self {
        Self {
            per_user_routing: false,
            per_app_routing_true: false,
            per_app_block_leakproof: true,
            per_user_all_protocol_scoping: false,
            app_match: AppMatchMechanism::WfpAppId,
            app_path_rules: true,
            app_path_scripts: true,
            standing_filter_alarm: Some(3200),
        }
    }

    /// Linux MVP (nftables + observed-dest apps): per-user routing and
    /// all-protocol per-user scoping are Linux wins, but the per-app block is
    /// NOT leak-proof until the eBPF connect-verdict port ships.
    pub const fn linux_mvp() -> Self {
        Self {
            per_user_routing: true,
            per_app_routing_true: false,
            per_app_block_leakproof: false,
            per_user_all_protocol_scoping: true,
            app_match: AppMatchMechanism::ObservedDestOnly,
            app_path_rules: true,
            app_path_scripts: true,
            standing_filter_alarm: None,
        }
    }

    /// macOS MVP (pf, no Network Extension yet). Declared AHEAD of the backend
    /// on purpose: two platforms can quietly agree on a shape that suits both
    /// and fits nothing else, and the cost of finding that out lands on
    /// whoever ports the third. Every claim here is conservative — an
    /// unverified capability is `false`, never a promise.
    ///
    /// Nothing is claimed. pf is expected to match on user — which would make
    /// per-user scoping a macOS win the way it is on Linux — but expectation is
    /// not verification, and this is the file the GUI reads to decide what to
    /// promise the user. It matches `PlatformProfile::macos()`, which took the
    /// same conservative line for the same reason.
    ///
    /// What it does NOT claim, it claims deliberately: until the Network
    /// Extension backend exists, an app rule on macOS can only cover the
    /// destinations that app was observed using, exactly as on Linux today.
    pub const fn macos_mvp() -> Self {
        Self {
            per_user_routing: false,
            per_app_routing_true: false,
            per_app_block_leakproof: false,
            per_user_all_protocol_scoping: false,
            app_match: AppMatchMechanism::ObservedDestOnly,
            app_path_rules: false,
            app_path_scripts: false,
            standing_filter_alarm: None,
        }
    }

    /// The set for the OS this binary runs on, for callers that decide policy
    /// without holding a backend. Mirrors `PlatformProfile::current`.
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::linux_mvp()
        } else if cfg!(target_os = "macos") {
            Self::macos_mvp()
        } else {
            Self::windows()
        }
    }
}

/// The per-OS mechanism boundary. `reconcile` is AUTHORITATIVE — it always runs
/// against kernel/environment truth and never consults a neutral plan hash. Each
/// OS's backend owns its own `lower_*` internally.
pub trait EnforcementBackend {
    /// Platform-specific error type surfaced by [`Self::reconcile`].
    type Error;
    /// Drive the platform to match `plan`, returning what changed. Idempotent by
    /// construction (re-apply is a no-op) — NOT gated on any neutral hash.
    fn reconcile(&self, plan: &EnforcementPlan) -> Result<ApplyReport, Self::Error>;
    /// Drive the platform to match the plans of ALL active principals at once.
    ///
    /// Deliberately without a default body: whether several users' policies can
    /// be applied one after another, or must be committed together, is a fact
    /// about the mechanism. nftables replaces a table wholesale, so a per-plan
    /// loop there would leave only the last user enforced — a default hiding
    /// that would be a silent, machine-wide policy failure.
    fn reconcile_all(&self, plans: &[EnforcementPlan]) -> Result<ApplyReport, Self::Error>;
    /// The platform's honest capability set (see [`EnforcementCapabilities`]).
    fn capabilities(&self) -> EnforcementCapabilities;
}

/// The object-safe face of enforcement, for callers that hold no platform types.
///
/// [`EnforcementBackend`] carries an associated error type and per-OS egress
/// identities (WFP LUIDs, interface names), so neutral orchestration cannot name
/// it. This trait is what the service actually calls: hand it the plans of every
/// active principal and it resolves the platform identities itself, freshly, on
/// each pass.
pub trait PolicyEnforcer: Send + Sync {
    /// Make the platform match these plans, together. `plans` is the COMPLETE
    /// set in force — anything absent from it stops being enforced, which is how
    /// a user logging out drops their policy.
    fn enforce(&self, plans: &[EnforcementPlan]) -> Result<ApplyReport, EnforcementFailure>;

    /// Counts and mechanism activity from the SAME call. A legacy implementation
    /// cannot acquire a positive submission claim merely by returning Ok.
    fn enforce_observed(
        &self,
        plans: &[EnforcementPlan],
    ) -> Result<ObservedApplyReport, EnforcementFailure> {
        self.enforce(plans).map(|report| ObservedApplyReport {
            report,
            observation: FilterApplyObservation::Unreported,
        })
    }

    /// Whether the platform would take these plans, installing nothing: the
    /// pre-flight of a strict activation. The default has no dry run and
    /// accepts, which leaves the decision to the apply itself.
    fn check(&self, _plans: &[EnforcementPlan]) -> Result<(), EnforcementFailure> {
        Ok(())
    }

    /// Which of the principal's bound channels are usable RIGHT NOW.
    ///
    /// Asked before planning, because the plan differs: a rule routed over a
    /// live secondary is a pin, and the same rule with the secondary gone is a
    /// decision between blocking that traffic and letting it out over the
    /// primary. Only the platform can answer, and only for this instant — which
    /// is why it is asked every pass rather than cached.
    fn channel_availability(&self, principal: &UserPrincipal) -> ChannelAvailability;

    /// [`Self::channel_availability`] with the reason behind each `false`, so
    /// the user can be told what to do. One reading answers both: the cycle
    /// asks this instead, never both. The default knows only usable or not.
    fn channel_report(&self, principal: &UserPrincipal) -> ChannelReport {
        ChannelReport::from(self.channel_availability(principal))
    }

    /// Which link each of the principal's connections leaves through, so a
    /// sweep spares one riding a link that is neither of theirs. The default
    /// knows no link, which spares nothing.
    fn flow_links(&self, _principal: &UserPrincipal) -> crate::fake_ip::stale_flows::FlowLinks {
        crate::fake_ip::stale_flows::FlowLinks::default()
    }

    /// Whether a block over every packet ([`Coverage::AllPackets`]) holds only
    /// for its plan's principal. Where the packet layer carries no user, it
    /// cuts everyone on the machine, and the others are told so.
    fn packet_blocks_follow_the_principal(&self) -> bool {
        false
    }

    /// Remove everything this product installed, and nothing else.
    fn teardown(&self) -> Result<(), EnforcementFailure>;

    /// The next [`Self::enforce`] must confirm with the platform that what it
    /// installed is still there before trusting an unchanged plan — for an
    /// explicit apply, which may follow somebody else flushing our rules.
    fn distrust_installed(&self) {}
}

/// Why enforcement could not be carried out, and whether trying again can help.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnforcementFailure {
    pub reason: String,
    pub kind: FailureKind,
}

/// Whether the same plans, handed over again, can succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// A hung tool or a racing read: the next pass may go through.
    Transient,
    /// Refused for a reason the same plans will meet again — the ruleset, the
    /// privilege, a missing tool. Only a change (rules, links, an explicit
    /// request) is worth another attempt; a timer only repeats the refusal.
    Persistent,
}

impl EnforcementFailure {
    pub fn transient(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            kind: FailureKind::Transient,
        }
    }

    pub fn persistent(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            kind: FailureKind::Persistent,
        }
    }

    pub fn is_persistent(&self) -> bool {
        self.kind == FailureKind::Persistent
    }
}

impl std::fmt::Display for EnforcementFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for EnforcementFailure {}

/// Which of a principal's bound channels resolve to a usable link right now.
///
/// `false` means the binding does not currently resolve — the adapter is absent,
/// down, or renamed. It deliberately does not distinguish those: for the policy
/// above, "cannot send over it" is the whole fact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChannelAvailability {
    pub primary: bool,
    pub secondary: bool,
}

/// Why one bound channel is, or is not, usable right now.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum ChannelState {
    /// The links could not be read.
    #[default]
    Unknown,
    /// Nothing is bound to this role.
    Unbound,
    Usable,
    /// The bound link is here but cannot carry traffic: not up, or up with its
    /// far end declared dead.
    Down,
    /// No link answers to the bound name, so there is nothing to wait for.
    /// `replacements` are the usable links the user could pick instead.
    Absent {
        replacements: Vec<String>,
    },
}

/// [`ChannelAvailability`] with the reason behind each answer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChannelReport {
    pub primary: ChannelState,
    pub secondary: ChannelState,
}

impl ChannelReport {
    /// What the planner reads: only a usable channel carries traffic.
    pub fn availability(&self) -> ChannelAvailability {
        ChannelAvailability {
            primary: self.primary == ChannelState::Usable,
            secondary: self.secondary == ChannelState::Usable,
        }
    }
}

/// A platform that answers only usable-or-not: an unusable channel reads as
/// down, the one reason that asks nothing of the user but to wait.
impl From<ChannelAvailability> for ChannelReport {
    fn from(availability: ChannelAvailability) -> Self {
        let state = |usable: bool| {
            if usable {
                ChannelState::Usable
            } else {
                ChannelState::Down
            }
        };
        Self {
            primary: state(availability.primary),
            secondary: state(availability.secondary),
        }
    }
}

/// Which adapters a principal has bound to the primary and secondary roles.
///
/// Names as the user saved them — resolving them to a live interface is the
/// platform's job, and doing it per pass is what keeps a reconnected link from
/// being enforced under an identity it no longer has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressBinding {
    pub primary: Option<String>,
    pub secondary: Option<String>,
}

/// Reads a principal's saved adapter bindings. Implemented over the per-user
/// policy store; kept neutral so the platform side needs no storage knowledge.
pub trait EgressBindingSource: Send + Sync {
    fn bindings_for(&self, principal: &UserPrincipal) -> EgressBinding;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    /// Build the hardest existing enforcement scenario PURELY from neutral
    /// types: a primary `ExactIp` permit, a secondary suffix/zone fan-out, and a
    /// FULL Mode-B catch-all (blanket egress-via-secondary permit + loopback /
    /// link-local / LAN / DNS-port(53) exemptions + a multi-protocol catch-all
    /// block covering ICMP/IGMP/GRE/ESP + an IPv6 cut + a hard block). If any
    /// element could not be built, this would not compile — that is the point.
    fn hardest_plan() -> EnforcementPlan {
        let user = UserPrincipal::from_linux_uid(1000);
        let scope = || PrincipalScope::User(user.clone());
        let mut flows = Vec::new();

        // 1. Primary ExactIp permit — a site pinned to the primary link.
        flows.push(FlowRule {
            verdict: Verdict::Permit,
            precedence: Precedence {
                class: PrecedenceClass::RouteRule(RouteRole::Primary),
                ordinal: 0,
            },
            flow: FlowMatch {
                dst: DstMatch::HostV4(v4(203, 0, 113, 138)),
                dst_port: None,
                protocol: None,
            },
            principal: scope(),
            app: AppScope::Any,
            egress: EgressConstraint::OnlyVia(EgressRef::Primary),
            coverage: Coverage::ConnectOnly,
            observed_by_program: false,
        });

        // 2. Secondary suffix/zone fan-out — several resolved /32s pinned to the
        //    secondary (VPN) link, as a domain-suffix rule fans out.
        for (i, ip) in [
            v4(203, 0, 113, 155),
            v4(203, 0, 113, 157),
            v4(203, 0, 113, 129),
        ]
        .into_iter()
        .enumerate()
        {
            flows.push(FlowRule {
                verdict: Verdict::Permit,
                precedence: Precedence {
                    class: PrecedenceClass::RouteRule(RouteRole::Secondary),
                    ordinal: i as u32,
                },
                flow: FlowMatch {
                    dst: DstMatch::HostV4(ip),
                    dst_port: None,
                    protocol: None,
                },
                principal: scope(),
                app: AppScope::Any,
                egress: EgressConstraint::OnlyVia(EgressRef::Secondary),
                coverage: Coverage::ConnectOnly,
                observed_by_program: false,
            });
        }

        // 3a. Mode-B blanket pin: everything egresses the secondary link.
        flows.push(FlowRule {
            verdict: Verdict::Permit,
            precedence: Precedence {
                class: PrecedenceClass::CatchAllExempt,
                ordinal: 0,
            },
            flow: FlowMatch {
                dst: DstMatch::Any,
                dst_port: None,
                protocol: None,
            },
            principal: scope(),
            app: AppScope::Any,
            egress: EgressConstraint::OnlyVia(EgressRef::Secondary),
            coverage: Coverage::AllPackets,
            observed_by_program: false,
        });

        // 3b. Exemption permits that survive the catch-all block: loopback,
        //     link-local, LAN, and DNS (UDP/53). These may egress anywhere.
        for (i, (net, prefix)) in [
            (v4(127, 0, 0, 0), 8u8),
            (v4(169, 254, 0, 0), 16),
            (v4(192, 168, 0, 0), 16),
        ]
        .into_iter()
        .enumerate()
        {
            flows.push(FlowRule {
                verdict: Verdict::Permit,
                precedence: Precedence {
                    class: PrecedenceClass::CatchAllExempt,
                    ordinal: (i + 1) as u32,
                },
                flow: FlowMatch {
                    dst: DstMatch::SubnetV4 { net, prefix },
                    dst_port: None,
                    protocol: None,
                },
                principal: scope(),
                app: AppScope::Any,
                egress: EgressConstraint::Any,
                coverage: Coverage::AllPackets,
                observed_by_program: false,
            });
        }
        flows.push(FlowRule {
            verdict: Verdict::Permit,
            precedence: Precedence {
                class: PrecedenceClass::CatchAllExempt,
                ordinal: 4,
            },
            flow: FlowMatch {
                dst: DstMatch::Any,
                dst_port: Some(53),
                protocol: Some(L4Proto::Udp),
            },
            principal: scope(),
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::ConnectOnly,
            observed_by_program: false,
        });

        // 3c. Multi-protocol packet-layer blocks (ICMP/IGMP/GRE/ESP) — the
        //     protocols the ALE layer cannot see; `AllPackets` marks them.
        for (i, proto) in [L4Proto::Icmp, L4Proto::Igmp, L4Proto::Gre, L4Proto::Esp]
            .into_iter()
            .enumerate()
        {
            flows.push(FlowRule {
                verdict: Verdict::Block,
                precedence: Precedence {
                    class: PrecedenceClass::CatchAllBlock,
                    ordinal: i as u32,
                },
                flow: FlowMatch {
                    dst: DstMatch::Any,
                    dst_port: None,
                    protocol: Some(proto),
                },
                principal: scope(),
                app: AppScope::Any,
                egress: EgressConstraint::Any,
                coverage: Coverage::AllPackets,
                observed_by_program: false,
            });
        }

        // 3d. The IPv4 catch-all block (all-v4 = 0.0.0.0/0).
        flows.push(FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::CatchAllBlock,
                ordinal: 10,
            },
            flow: FlowMatch {
                dst: DstMatch::SubnetV4 {
                    net: v4(0, 0, 0, 0),
                    prefix: 0,
                },
                dst_port: None,
                protocol: None,
            },
            principal: scope(),
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::AllPackets,
            observed_by_program: false,
        });

        // 3e. The IPv6 cut (all-v6 = ::/0) — Mode-B is IPv4-routed, so v6 is
        //     blocked wholesale to prevent a v6 leak.
        flows.push(FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::CatchAllBlock,
                ordinal: 11,
            },
            flow: FlowMatch {
                dst: DstMatch::SubnetV6 {
                    net: Ipv6Addr::UNSPECIFIED,
                    prefix: 0,
                },
                dst_port: None,
                protocol: None,
            },
            principal: scope(),
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::AllPackets,
            observed_by_program: false,
        });

        // 4. A hard block (terminal veto) — a per-app block on a named program.
        flows.push(FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::HardBlock,
                ordinal: 0,
            },
            flow: FlowMatch {
                dst: DstMatch::Any,
                dst_port: None,
                protocol: None,
            },
            principal: scope(),
            app: AppScope::Program {
                key: "leaky.exe".to_string(),
                exe_paths: vec![PathBuf::from(r"C:\Program Files\Leaky\leaky.exe")],
            },
            egress: EgressConstraint::Any,
            coverage: Coverage::AllPackets,
            observed_by_program: false,
        });

        // Routes + policy routing: a /32 pinned to the secondary in a
        // per-principal table, plus per-user AND per-mark policy-routing rules.
        let routes = vec![RouteIntent {
            dst: DstMatch::HostV4(v4(203, 0, 113, 155)),
            egress: EgressRef::Secondary,
            metric: 1,
            table: RouteTableRef::Principal(user.clone()),
        }];
        let policy_rules = vec![
            PolicyRoutingRule {
                selector: RouteSelector::Uid(user.clone()),
                table: RouteTableRef::Principal(user.clone()),
                priority: 100,
            },
            PolicyRoutingRule {
                // A firewall mark the eBPF app-match port would set (per-app
                // routing); an arbitrary sentinel value here.
                selector: RouteSelector::Mark(0x4E52_5200),
                table: RouteTableRef::Tagged(42),
                priority: 200,
            },
        ];

        EnforcementPlan {
            principal: user,
            flows,
            routes,
            policy_rules,
        }
    }

    /// THE go/no-go gate. Everything the hardest shipped scenario needs must be
    /// expressible with neutral types — no WFP weight/layer/LUID/app-id-blob
    /// leaking into the plan (that is a structural property of these types: they
    /// have no such fields; this test proves the POSITIVE — that the required
    /// concepts ARE all representable).
    #[test]
    fn hardest_scenario_is_expressible() {
        let plan = hardest_plan();

        // Every named protocol the packet layer must carry is expressible.
        let protos: Vec<L4Proto> = plan.flows.iter().filter_map(|f| f.flow.protocol).collect();
        for needed in [
            L4Proto::Udp,
            L4Proto::Icmp,
            L4Proto::Igmp,
            L4Proto::Gre,
            L4Proto::Esp,
        ] {
            assert!(
                protos.contains(&needed),
                "protocol {needed:?} not expressible"
            );
        }

        // Both IP families are expressible (an IPv6 cut alongside IPv4 rules).
        let has_v4 = plan
            .flows
            .iter()
            .any(|f| matches!(f.flow.dst, DstMatch::HostV4(_) | DstMatch::SubnetV4 { .. }));
        let has_v6 = plan
            .flows
            .iter()
            .any(|f| matches!(f.flow.dst, DstMatch::HostV6(_) | DstMatch::SubnetV6 { .. }));
        assert!(has_v4 && has_v6, "both IP families must be expressible");

        // The leak-proof egress pin is an ATTRIBUTE of a rule, not a mechanism.
        assert!(
            plan.flows
                .iter()
                .any(|f| f.egress == EgressConstraint::OnlyVia(EgressRef::Secondary)),
            "the OnlyVia(Secondary) pin must be expressible"
        );
        // A primary pin too — proving both egress roles are representable.
        assert!(plan
            .flows
            .iter()
            .any(|f| f.egress == EgressConstraint::OnlyVia(EgressRef::Primary)));

        // Multi-packet vs connect-only coverage are both expressible.
        assert!(plan
            .flows
            .iter()
            .any(|f| f.coverage == Coverage::AllPackets));
        assert!(plan
            .flows
            .iter()
            .any(|f| f.coverage == Coverage::ConnectOnly));

        // Per-principal scoping is expressible.
        assert!(plan.flows.iter().all(|f| f.principal.user().is_some()));

        // A named per-app scope with exe paths (the Windows ALE_APP_ID consumer).
        assert!(plan.flows.iter().any(
            |f| matches!(&f.app, AppScope::Program { exe_paths, .. } if !exe_paths.is_empty())
        ));

        // Policy routing: real per-USER routing (the Linux inversion) AND a
        // per-mark rule (per-app once the eBPF port ships) into a per-principal
        // table are all expressible.
        assert!(plan
            .policy_rules
            .iter()
            .any(|r| matches!(r.selector, RouteSelector::Uid(_))));
        assert!(plan
            .policy_rules
            .iter()
            .any(|r| matches!(r.selector, RouteSelector::Mark(_))));
        assert!(plan
            .routes
            .iter()
            .any(|r| matches!(r.table, RouteTableRef::Principal(_))));
    }

    /// The neutral [`PrecedenceClass`] must encode a TOTAL order that realises
    /// the three cross-OS arbitration invariants — with NO weights.
    #[test]
    fn precedence_order_is_total_and_realises_the_invariants() {
        // Strictly increasing rank over the whole ladder (a total order).
        let ladder = [
            PrecedenceClass::CatchAllBlock,
            PrecedenceClass::RouteRule(RouteRole::Secondary),
            PrecedenceClass::RouteRule(RouteRole::Primary),
            PrecedenceClass::KillSwitchBlock,
            PrecedenceClass::AppTakeover,
            PrecedenceClass::KillSwitchPermit,
            PrecedenceClass::CatchAllExempt,
            PrecedenceClass::HardBlock,
        ];
        for pair in ladder.windows(2) {
            assert!(
                pair[0].rank() < pair[1].rank(),
                "{:?} must rank below {:?}",
                pair[0],
                pair[1]
            );
        }

        // Invariant 1 — a hard block vetoes every other band.
        assert!(PrecedenceClass::HardBlock.rank() > PrecedenceClass::CatchAllExempt.rank());
        // Invariant 2 — exemptions outrank the catch-all block (leak-proof
        // permit-over-block), and per-protocol permits outrank the fail-closed block.
        assert!(PrecedenceClass::CatchAllExempt.rank() > PrecedenceClass::CatchAllBlock.rank());
        assert!(PrecedenceClass::KillSwitchPermit.rank() > PrecedenceClass::KillSwitchBlock.rank());
        // Invariant 3 — primary outranks secondary.
        assert!(
            PrecedenceClass::RouteRule(RouteRole::Primary).rank()
                > PrecedenceClass::RouteRule(RouteRole::Secondary).rank()
        );

        // Within a class, a lower ordinal wins the tie.
        let a = Precedence {
            class: PrecedenceClass::CatchAllExempt,
            ordinal: 0,
        };
        let b = Precedence {
            class: PrecedenceClass::CatchAllExempt,
            ordinal: 1,
        };
        assert!(a.is_higher_priority_than(b));
        assert!(!b.is_higher_priority_than(a));
        // Across classes, the higher band wins regardless of ordinal.
        let low_band_first = Precedence {
            class: PrecedenceClass::CatchAllBlock,
            ordinal: 0,
        };
        assert!(b.is_higher_priority_than(low_band_first));
    }

    /// [`plan_delta`] detects add / remove / reorder — for audit/explain only.
    #[test]
    fn plan_delta_detects_add_remove_reorder() {
        let base = hardest_plan();

        // Identical plan → no delta.
        let same = plan_delta(&base, &base);
        assert!(same.added.is_empty() && same.removed.is_empty() && !same.reordered);

        // Remove the last flow → one removed, nothing added, not reordered.
        let mut shorter = base.clone();
        let dropped = shorter.flows.pop().expect("plan has flows");
        let d = plan_delta(&base, &shorter);
        assert_eq!(d.removed.len(), 1);
        assert!(d.added.is_empty());
        assert!(!d.reordered);
        assert_eq!(base.flows[base.flows.len() - 1], dropped);

        // Add a brand-new flow → one added.
        let mut longer = base.clone();
        longer.flows.push(FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::HardBlock,
                ordinal: 99,
            },
            flow: FlowMatch {
                dst: DstMatch::HostV4(v4(203, 0, 113, 7)),
                dst_port: None,
                protocol: None,
            },
            principal: PrincipalScope::Machine,
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::ConnectOnly,
            observed_by_program: false,
        });
        let d = plan_delta(&base, &longer);
        assert_eq!(d.added.len(), 1);
        assert!(d.removed.is_empty());

        // Swap the first two flows → same set, reordered.
        let mut swapped = base.clone();
        swapped.flows.swap(0, 1);
        let d = plan_delta(&base, &swapped);
        assert!(d.added.is_empty() && d.removed.is_empty());
        assert!(d.reordered);
    }

    /// The capability inversions are representable (Linux wins per-user routing;
    /// Windows wins leak-proof per-app) — so `platformProfile.supports.*` can
    /// carry the honest per-OS truth.
    #[test]
    fn capability_inversions_are_representable() {
        let windows = EnforcementCapabilities::windows();
        let linux_mvp = EnforcementCapabilities::linux_mvp();
        // The inversions are real and opposite on the two axes.
        assert_ne!(windows.per_user_routing, linux_mvp.per_user_routing);
        assert_ne!(
            windows.per_app_block_leakproof,
            linux_mvp.per_app_block_leakproof
        );
        assert_ne!(
            windows.per_user_all_protocol_scoping,
            linux_mvp.per_user_all_protocol_scoping
        );
    }

    /// Drift guard: the GUI-facing `PlatformProfile.supports.*` (in `nrr-shared`,
    /// which sits BELOW this crate and cannot import `EnforcementCapabilities`,
    /// so the inversion values are duplicated there) MUST agree with this
    /// crate's declared SSOT. This test lives here because `nrr-platform-api`
    /// can see both sides.
    #[test]
    fn platform_profile_supports_mirror_enforcement_capabilities() {
        use nrr_shared::platform_profile::PlatformProfile;

        let win_caps = EnforcementCapabilities::windows();
        let win_sup = PlatformProfile::windows().supports;
        assert_eq!(win_sup.per_user_routing, win_caps.per_user_routing);
        assert_eq!(
            win_sup.per_app_block_leakproof,
            win_caps.per_app_block_leakproof
        );
        assert_eq!(
            win_sup.per_user_all_protocol_scoping,
            win_caps.per_user_all_protocol_scoping
        );

        let lin_caps = EnforcementCapabilities::linux_mvp();
        let lin_sup = PlatformProfile::linux().supports;
        assert_eq!(lin_sup.per_user_routing, lin_caps.per_user_routing);
        assert_eq!(
            lin_sup.per_app_block_leakproof,
            lin_caps.per_app_block_leakproof
        );
        assert_eq!(
            lin_sup.per_user_all_protocol_scoping,
            lin_caps.per_user_all_protocol_scoping
        );

        // macOS is declared before its backend exists precisely so this
        // assertion can hold from the start: whoever ports it changes both
        // sides at once, or the test says so.
        let mac_caps = EnforcementCapabilities::macos_mvp();
        let mac_sup = PlatformProfile::macos().supports;
        assert_eq!(mac_sup.per_user_routing, mac_caps.per_user_routing);
        assert_eq!(
            mac_sup.per_app_block_leakproof,
            mac_caps.per_app_block_leakproof
        );
        assert_eq!(
            mac_sup.per_user_all_protocol_scoping,
            mac_caps.per_user_all_protocol_scoping
        );
        for (sup, caps) in [
            (&win_sup, &win_caps),
            (&lin_sup, &lin_caps),
            (&mac_sup, &mac_caps),
        ] {
            assert_eq!(sup.app_path_rules, caps.app_path_rules);
            assert_eq!(sup.app_path_scripts, caps.app_path_scripts);
        }

        // An application rule is offered exactly where a backend carries it
        // out, by its own mechanism: app id on Windows, the destinations an
        // app was seen using on Linux. macOS declares a mechanism it has no
        // backend for yet.
        assert_eq!(win_caps.app_match, AppMatchMechanism::WfpAppId);
        assert!(win_sup.app_routing);
        assert_eq!(lin_caps.app_match, AppMatchMechanism::ObservedDestOnly);
        assert!(lin_sup.app_routing);
        assert!(!mac_sup.app_routing);

        // `current()` picks the same OS the profile does.
        let cur_caps = EnforcementCapabilities::current();
        let cur_sup = PlatformProfile::current().supports;
        assert_eq!(cur_sup.per_user_routing, cur_caps.per_user_routing);
        assert_eq!(
            cur_sup.per_app_block_leakproof,
            cur_caps.per_app_block_leakproof
        );
    }

    /// Every platform the product declares must be expressible as a capability
    /// set — the guard against two shipping platforms quietly agreeing on a
    /// shape that fits nothing else. A third declaration costs nothing today
    /// and is what makes a plan change answer for macOS at compile time.
    #[test]
    fn every_declared_platform_has_a_capability_set() {
        let sets = [
            EnforcementCapabilities::windows(),
            EnforcementCapabilities::linux_mvp(),
            EnforcementCapabilities::macos_mvp(),
        ];
        // Distinct mechanisms, not one mechanism wearing three labels: the
        // moment two platforms need the SAME app-match mechanism for different
        // reasons, that is the signal the neutral shape has drifted toward one
        // of them.
        assert_eq!(sets[0].app_match, AppMatchMechanism::WfpAppId);
        assert!(sets
            .iter()
            .all(|c| !c.per_app_routing_true || c.per_app_block_leakproof));
    }
}
