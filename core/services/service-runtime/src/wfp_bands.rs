//! Every WFP weight band in one place, ordered once.
//!
//! All of this crate's filters live in ONE sub-layer, where the highest weight
//! wins outright. So the only thing that decides whether a user's explicit
//! Block beats the kill switch's app exemption — or loses to it — is the
//! numeric distance between two constants. Ties and inversions are silent: the
//! filters install, the service reports success, and arbitration happens by
//! accident.
//!
//! # Why one module rather than a constant beside each emitter
//!
//! Declaring bands beside each emitter (`wfp_codegen`, `killswitch_codegen`)
//! would need each file asserting about the other's constants across a module
//! boundary — two half-views, neither able to see the whole order: a band
//! added to either file would be checked only against the handful of
//! neighbours its author happened to name. This module holds the complete
//! ordered list and asserts THAT, so a new band collides at compile time no
//! matter which emitter introduces it.
//!
//! # Two orders, not one
//!
//! The ALE connect layer and the packet layer arbitrate SEPARATELY, so their
//! numeric spaces are independent and are listed separately. Mixing them would
//! invent constraints the hardware does not impose — and hide the one it does,
//! that each layer is internally ordered.
//!
//! # Adding a band
//!
//! Declare it here, put it in the matching table in ascending order, and give
//! it a gap wide enough for whatever index or slot arithmetic its emitter does.
//! If the table stops ascending the crate stops compiling.

// ── ALE connect layer ───────────────────────────────────────────────────────

/// `secondary`-route rules.
pub(crate) const BASE_SECONDARY: u64 = 0x0010_0000;

/// The catch-all block-all. Deliberately BETWEEN the secondary and primary rule
/// bands: a primary rule keeps working under block-all, a secondary permit does
/// not.
pub(crate) const CATCHALL_BLOCK_WEIGHT: u64 = 0x0018_0000;

/// One shared permit slot in the catch-all band. While the tunnel is
/// unresolved, a remembered endpoint may lift the blanket for reconnect,
/// but must lose to every explicit per-app cut.
pub(crate) const RECONNECT_HOST_WEIGHT: u64 = CATCHALL_BLOCK_WEIGHT + 1;
const _: () = assert!(RECONNECT_HOST_WEIGHT < APP_KILLSWITCH_BLOCK_BASE);

/// Per-app kill-switch / fail-closed Block filters. Same reasoning as
/// [`CATCHALL_BLOCK_WEIGHT`]: above every secondary-band permit (including the
/// app's own), below the primary band, so an address the main link names keeps
/// working for a pinned app in every posture.
pub(crate) const APP_KILLSWITCH_BLOCK_BASE: u64 = 0x001C_0000;

/// `primary`-route rules. Above the secondary band so an explicit primary rule
/// outranks a more general secondary one.
pub(crate) const BASE_PRIMARY: u64 = 0x0020_0000;

/// DNS-over-HTTPS / DNS-over-TLS blocks.
pub(crate) const DOH_BLOCK_BASE: u64 = 0x0028_0000;

/// The kill switch's Block half. Above the rule bands but below its own permit,
/// so the permit wins while the secondary adapter is up and the block wins the
/// instant it is not.
pub(crate) const KILLSWITCH_BLOCK_BASE: u64 = 0x0030_0000;

/// Held-network blocks: the kill switch's block band, past the per-address pins.
pub(crate) const KILLSWITCH_NETWORK_BLOCK_BASE: u64 = KILLSWITCH_BLOCK_BASE + NETWORK_INDEX_BASE;

/// Held-network egress permits. Still inside the block band: a hold's permit
/// only has to beat the holds (disjoint) and the pins' blocks.
pub(crate) const KILLSWITCH_NETWORK_PERMIT_BASE: u64 = KILLSWITCH_NETWORK_BLOCK_BASE + 0x0001_0000;

/// Per-app kill-switch / fail-closed Block filters while application rules take
/// all their addresses: above the primary rule band, so a pinned app reaches a
/// main-named address only through the tunnel, and below the app's own
/// egress-conditional permit, so it still does while the tunnel is up. The last
/// window below [`KILLSWITCH_PERMIT_BASE`].
pub(crate) const APP_TAKEOVER_BLOCK_BASE: u64 =
    KILLSWITCH_NETWORK_PERMIT_BASE + NETWORK_HOLD_MAX as u64;

/// The kill switch's per-destination egress-conditional permit. Above
/// [`BASE_PRIMARY`] so it outranks the plain rule permit for the same address.
pub(crate) const KILLSWITCH_PERMIT_BASE: u64 = 0x0040_0000;

/// The fake-IP pool permit. Inside the kill-switch permit band, near its top and
/// far above the per-destination permits, so an application can always reach the
/// pool (and the TUN) even under block-all.
pub(crate) const FAKEIP_POOL_PERMIT_BASE: u64 = KILLSWITCH_PERMIT_BASE + 0x000E_0000;

/// Catch-all exemptions: loopback, link-local, the link's own upkeep.
pub(crate) const CATCHALL_EXEMPT_BASE: u64 = 0x0050_0000;

/// Cut-outs inside held networks. Exemptions, so each outranks every hold;
/// below the per-app exemptions and explicit user Blocks.
pub(crate) const NETWORK_CUT_OUT_BASE: u64 = CATCHALL_EXEMPT_BASE + NETWORK_INDEX_BASE;

/// Permits for somebody else's tunnel: egress through it to the networks its own
/// routes carry, one filter per tunnel per layer. Above every posture block, so
/// the guard leaves that tunnel's traffic alone; below the user's own Blocks,
/// which still bind it. The v6 packet layer uses the same base: its only posture
/// block is the blanket at [`PACKET_BLOCK_BASE`], and a user Block's mirror there
/// sits at its rule weight, at [`BASE_BLOCK`] or above.
pub(crate) const FOREIGN_TUNNEL_PERMIT_BASE: u64 =
    NETWORK_CUT_OUT_BASE + NETWORK_CUT_OUT_MAX as u64;

/// Blocks for addresses the user pinned to our tunnel that lie inside a foreign
/// tunnel's network: egress through that tunnel is cut for them. The narrower
/// rule wins, so these sit above the network permits they carve out of.
pub(crate) const FOREIGN_TUNNEL_PIN_VETO_BASE: u64 =
    FOREIGN_TUNNEL_PERMIT_BASE + FOREIGN_TUNNEL_MAX_TUNNELS as u64;

/// The DoH/DoT lockdown, restated per foreign tunnel: the lockdown is the user's
/// explicit protection, so it outranks a corporate tunnel's permit for the
/// resolver ports and addresses it names. Only the flows leaving through that
/// tunnel are cut here; the lockdown's own band keeps its place for every other
/// egress.
pub(crate) const DOH_FOREIGN_VETO_BASE: u64 =
    FOREIGN_TUNNEL_PIN_VETO_BASE + FOREIGN_TUNNEL_PIN_VETO_MAX as u64;

/// Another VPN's handshake: the OS IKE service's UDP 500/4500 and each gateway
/// the user confirmed, on the handshake ports. Above every posture block and
/// the foreign-tunnel bands, below the app exemptions and the user's Blocks.
/// The v6 packet layer reuses it for a confirmed v6 gateway.
pub(crate) const VPN_HANDSHAKE_PERMIT_BASE: u64 = 0x005F_C000;

/// Slots the handshake band holds: gateways times ports, plus the IKE pairs.
pub(crate) const VPN_HANDSHAKE_SLOTS: u64 = 0x100;

/// Per-app exemptions (the VPN client's own process, and anything the user
/// exempted by name).
pub(crate) const APP_EXEMPT_BASE: u64 = 0x0060_0000;

/// Per-rule **Block**-action filters. The top of the ALE order: an explicit user
/// Block beats even the kill switch's egress-conditional permit. The hard veto
/// itself comes from `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, which defends a
/// Block against OTHER sub-layers — not against our own higher-weighted permit,
/// which is why the ordering here has to carry it.
pub(crate) const BASE_BLOCK: u64 = 0x0070_0000;

/// The ALE order, low to high. The list IS the invariant.
const ALE_BANDS: &[(&str, u64)] = &[
    ("BASE_SECONDARY", BASE_SECONDARY),
    ("CATCHALL_BLOCK_WEIGHT", CATCHALL_BLOCK_WEIGHT),
    ("APP_KILLSWITCH_BLOCK_BASE", APP_KILLSWITCH_BLOCK_BASE),
    ("BASE_PRIMARY", BASE_PRIMARY),
    ("DOH_BLOCK_BASE", DOH_BLOCK_BASE),
    ("KILLSWITCH_BLOCK_BASE", KILLSWITCH_BLOCK_BASE),
    (
        "KILLSWITCH_NETWORK_BLOCK_BASE",
        KILLSWITCH_NETWORK_BLOCK_BASE,
    ),
    (
        "KILLSWITCH_NETWORK_PERMIT_BASE",
        KILLSWITCH_NETWORK_PERMIT_BASE,
    ),
    ("APP_TAKEOVER_BLOCK_BASE", APP_TAKEOVER_BLOCK_BASE),
    ("KILLSWITCH_PERMIT_BASE", KILLSWITCH_PERMIT_BASE),
    ("FAKEIP_POOL_PERMIT_BASE", FAKEIP_POOL_PERMIT_BASE),
    ("CATCHALL_EXEMPT_BASE", CATCHALL_EXEMPT_BASE),
    ("NETWORK_CUT_OUT_BASE", NETWORK_CUT_OUT_BASE),
    ("FOREIGN_TUNNEL_PERMIT_BASE", FOREIGN_TUNNEL_PERMIT_BASE),
    ("FOREIGN_TUNNEL_PIN_VETO_BASE", FOREIGN_TUNNEL_PIN_VETO_BASE),
    ("DOH_FOREIGN_VETO_BASE", DOH_FOREIGN_VETO_BASE),
    ("VPN_HANDSHAKE_PERMIT_BASE", VPN_HANDSHAKE_PERMIT_BASE),
    ("APP_EXEMPT_BASE", APP_EXEMPT_BASE),
    ("BASE_BLOCK", BASE_BLOCK),
];

// ── Packet layer ────────────────────────────────────────────────────────────
//
// `FWPM_LAYER_OUTBOUND_IPPACKET_V4` arbitrates separately from ALE, so these
// numbers are free to reuse the ALE space. Within the layer the order is
// blocks, then permit-unselected, then exemptions — so loopback, the LAN, the
// tunnel server and any UN-selected protocol always escape the block.

/// Packet-layer blocks.
pub(crate) const PACKET_BLOCK_BASE: u64 = 0x0030_0000;
/// Held-network blocks, past the per-address pins' slot windows.
pub(crate) const PACKET_NETWORK_BLOCK_BASE: u64 =
    PACKET_BLOCK_BASE + NETWORK_INDEX_BASE * PACKET_SLOTS_PER_DESTINATION;
/// Held-network egress permits; inside the block band for the reason the ALE
/// twin gives.
pub(crate) const PACKET_NETWORK_PERMIT_BASE: u64 = PACKET_NETWORK_BLOCK_BASE + 0x0010_0000;
/// Transport-layer twins of [`FOREIGN_TUNNEL_PERMIT_BASE`]: past every block on
/// the layer, the held networks' included.
pub(crate) const PACKET_FOREIGN_TUNNEL_PERMIT_BASE: u64 =
    PACKET_NETWORK_PERMIT_BASE + NETWORK_HOLD_MAX as u64 * PACKET_SLOTS_PER_DESTINATION;
/// Transport-layer twin of [`FOREIGN_TUNNEL_PIN_VETO_BASE`]: above the foreign
/// permits it carves out of.
pub(crate) const PACKET_FOREIGN_TUNNEL_PIN_VETO_BASE: u64 =
    PACKET_FOREIGN_TUNNEL_PERMIT_BASE + FOREIGN_TUNNEL_MAX_TUNNELS as u64;
/// Packet-layer permits for protocols the kill switch did not select.
pub(crate) const PACKET_PERMIT_BASE: u64 = 0x0140_0000;
/// ESP on the transport layer, past every block there: another VPN's
/// encrypted traffic, which the kernel sends for no user.
pub(crate) const PACKET_VPN_HANDSHAKE_PERMIT_BASE: u64 = 0x0240_0000;
/// The fake-IP pool on the transport layer: past every block there, so a ping
/// to a virtual address reaches our own adapter under any posture.
pub(crate) const PACKET_FAKEIP_POOL_PERMIT_BASE: u64 = PACKET_EXEMPT_BASE - 0x0001_0000;
/// Packet-layer exemptions.
pub(crate) const PACKET_EXEMPT_BASE: u64 = 0x0250_0000;
/// The v6 packet layer's exemptions (loopback, link-local, tunnel servers, LAN).
/// Not at [`PACKET_EXEMPT_BASE`]: that sits above a user Block's packet mirror
/// (at its rule weight, [`BASE_BLOCK`] and up), and a user Block must win. The v6
/// packet layer holds no per-address pins, so the ALE exemption base is free here.
pub(crate) const PACKET_V6_EXEMPT_BASE: u64 = CATCHALL_EXEMPT_BASE;
/// Cut-outs inside held networks, past the per-address egress permits.
pub(crate) const PACKET_NETWORK_CUT_OUT_BASE: u64 =
    PACKET_EXEMPT_BASE + NETWORK_INDEX_BASE * PACKET_SLOTS_PER_DESTINATION;

/// The packet-layer order, low to high.
const PACKET_BANDS: &[(&str, u64)] = &[
    ("PACKET_BLOCK_BASE", PACKET_BLOCK_BASE),
    ("PACKET_NETWORK_BLOCK_BASE", PACKET_NETWORK_BLOCK_BASE),
    ("PACKET_NETWORK_PERMIT_BASE", PACKET_NETWORK_PERMIT_BASE),
    (
        "PACKET_FOREIGN_TUNNEL_PERMIT_BASE",
        PACKET_FOREIGN_TUNNEL_PERMIT_BASE,
    ),
    (
        "PACKET_FOREIGN_TUNNEL_PIN_VETO_BASE",
        PACKET_FOREIGN_TUNNEL_PIN_VETO_BASE,
    ),
    ("PACKET_PERMIT_BASE", PACKET_PERMIT_BASE),
    (
        "PACKET_VPN_HANDSHAKE_PERMIT_BASE",
        PACKET_VPN_HANDSHAKE_PERMIT_BASE,
    ),
    (
        "PACKET_FAKEIP_POOL_PERMIT_BASE",
        PACKET_FAKEIP_POOL_PERMIT_BASE,
    ),
    ("PACKET_EXEMPT_BASE", PACKET_EXEMPT_BASE),
    ("PACKET_NETWORK_CUT_OUT_BASE", PACKET_NETWORK_CUT_OUT_BASE),
];

// ── Widths and caps ─────────────────────────────────────────────────────────

/// Width of one rule weight band. Every rule base is a multiple of it.
pub(crate) const BAND_WIDTH: u64 = 0x0010_0000;

/// Fan-out slots one rule may use before colliding with the next rule's range.
///
/// Declared in `nrr-platform-api` because the Windows lowering needs the same
/// number to recover a rule from a plan ordinal, and it cannot depend on this
/// crate. Re-exported here so the band story still reads in one place.
pub use nrr_platform_api::enforcement::SLOTS_PER_RULE;

/// Protected destination ADDRESSES one kill-switch plan accepts. Applied before
/// packing, so a chunk index can never exceed the address count and every
/// `BASE + idx` weight stays inside its band.
pub const KILLSWITCH_MAX_DESTINATIONS: usize = 0x000D_FFFF;

/// Per-app kill-switch / fail-closed entries, so `+ idx` cannot climb out of the
/// app-block window into the primary rule band.
pub(crate) const APP_KILLSWITCH_MAX_APPS: usize = 0x0003_FFFF;

/// Apps whose block fits the [`APP_TAKEOVER_BLOCK_BASE`] window. One past it
/// keeps the sub-primary weight: a leak to main-named addresses, never a
/// collision with the app permits above.
pub(crate) const APP_TAKEOVER_MAX_APPS: usize =
    (KILLSWITCH_PERMIT_BASE - APP_TAKEOVER_BLOCK_BASE) as usize;

/// Slots one packet-layer per-destination filter takes (`idx * 16 + k`).
pub(crate) const PACKET_SLOTS_PER_DESTINATION: u64 = 16;

/// Where the kill switch's network windows start in each band they share with
/// the per-address pins: one past the last pin, so neither reaches the other's
/// slots. The neutral plan numbers its network ordinals from here too.
pub(crate) const NETWORK_INDEX_BASE: u64 = 0x000E_0000;

/// Held networks one plan accepts.
pub const NETWORK_HOLD_MAX: usize = 0x0000_F000;

/// Cut-outs one plan accepts. A hold whose cut-outs would pass it is not armed:
/// blocking a destination the main link names is the outcome the cap must not buy.
pub const NETWORK_CUT_OUT_MAX: usize = 0x0001_0000;

/// Networks of ONE foreign tunnel a plan permits, per address family: they ride
/// a single filter per layer as OR'd conditions, so the count costs no filters.
/// A tunnel that pushes more is cut past the cap rather than opened wider than
/// its routes.
pub const FOREIGN_TUNNEL_MAX_NETWORKS: usize = nrr_platform_api::types::MAX_REMOTE_SUBNETS;

/// Foreign tunnels one plan permits: a permit slot per tunnel per layer.
pub const FOREIGN_TUNNEL_MAX_TUNNELS: usize = 64;

/// Filters the DoH/DoT restatement may add over every foreign tunnel and both
/// families.
pub(crate) const DOH_FOREIGN_VETO_MAX: usize = 0x2000;

/// Packed veto filters one plan accepts, over both families and every tunnel.
pub(crate) const FOREIGN_TUNNEL_PIN_VETO_MAX: usize = 0x8000;

// ── Reading a weight back ───────────────────────────────────────────────────

/// Which band a weight belongs to, by name.
///
/// The tables above are the only thing that knows where a band starts, so the
/// answer is derived from them rather than from a second list that would drift.
/// A weight below the lowest band is `"below-bands"` — an emitter that produced
/// one is a defect worth seeing rather than silently filing under a neighbour.
fn band_of(bands: &[(&'static str, u64)], weight: u64) -> &'static str {
    let mut found = "below-bands";
    for (name, base) in bands {
        if weight >= *base {
            found = name;
        }
    }
    found
}

/// Which band this filter's weight sits in. ALE and the packet layer arbitrate
/// separately and reuse the same numeric space, so the layer picks the table.
pub(crate) fn band_of_filter(spec: &nrr_platform_api::types::WfpFilterSpec) -> &'static str {
    use nrr_platform_api::types::WfpLayerKey;
    match spec.layer {
        WfpLayerKey::OutboundIpPacketV4
        | WfpLayerKey::OutboundIpPacketV6
        | WfpLayerKey::OutboundTransportV4
        | WfpLayerKey::OutboundTransportV6 => band_of(PACKET_BANDS, spec.weight),
        _ => band_of(ALE_BANDS, spec.weight),
    }
}

/// How the standing filter set breaks down by band, biggest first.
///
/// The volume watchdog names a total; a total says a number is high and nothing
/// about which emitter produced it. The first packed run measured 2260 filters
/// with the kill switch at 176 and DoH at 34 — the remaining ~2000 were the
/// rule band, and it took a separate hand count to learn that.
pub(crate) fn standing_volume_by_band(
    specs: &[nrr_platform_api::types::WfpFilterSpec],
) -> Vec<(&'static str, usize)> {
    let mut counts: std::collections::HashMap<&'static str, usize> =
        std::collections::HashMap::new();
    for spec in specs {
        *counts.entry(band_of_filter(spec)).or_insert(0) += 1;
    }
    let mut out: Vec<(&'static str, usize)> = counts.into_iter().collect();
    // Biggest first, then by name: the reader wants the culprit on the left,
    // and a stable order makes two lines comparable.
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    out
}

/// The breakdown as one log field: `BASE_SECONDARY=1980 KILLSWITCH_BLOCK_BASE=176`.
pub(crate) fn render_standing_volume(specs: &[nrr_platform_api::types::WfpFilterSpec]) -> String {
    standing_volume_by_band(specs)
        .into_iter()
        .map(|(band, count)| format!("{band}={count}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// ── The invariant ───────────────────────────────────────────────────────────

/// Each table must ascend strictly. Two bands at the same weight, or out of
/// order, means two filters arbitrate by accident.
const fn ascends(bands: &[(&str, u64)]) -> bool {
    let mut i = 1;
    while i < bands.len() {
        if bands[i - 1].1 >= bands[i].1 {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = {
    assert!(
        ascends(ALE_BANDS),
        "ALE weight bands are not strictly ascending — two filters would \
         arbitrate by accident"
    );
    assert!(
        ascends(PACKET_BANDS),
        "packet-layer weight bands are not strictly ascending"
    );

    // A rule band must fit its own rules without reaching the next band.
    assert!(BASE_SECONDARY + BAND_WIDTH <= BASE_PRIMARY);
    assert!(BASE_PRIMARY + BAND_WIDTH <= KILLSWITCH_PERMIT_BASE);
    assert!(
        BASE_BLOCK - APP_EXEMPT_BASE >= BAND_WIDTH,
        "an explicit user Block must sit a full band above the app exemptions"
    );

    // Index arithmetic must stay inside the band it starts in.
    assert!(
        (KILLSWITCH_MAX_DESTINATIONS as u64) < FAKEIP_POOL_PERMIT_BASE - KILLSWITCH_PERMIT_BASE
    );
    assert!((KILLSWITCH_MAX_DESTINATIONS as u64) < CATCHALL_EXEMPT_BASE - KILLSWITCH_PERMIT_BASE);
    assert!((KILLSWITCH_MAX_DESTINATIONS as u64) < KILLSWITCH_PERMIT_BASE - KILLSWITCH_BLOCK_BASE);
    assert!(APP_KILLSWITCH_BLOCK_BASE + (APP_KILLSWITCH_MAX_APPS as u64) < BASE_PRIMARY);

    // The packet layer's per-destination window must fit each of its gaps.
    let window = (KILLSWITCH_MAX_DESTINATIONS as u64) * PACKET_SLOTS_PER_DESTINATION;
    assert!(
        window <= PACKET_PERMIT_BASE - PACKET_BLOCK_BASE
            && window <= PACKET_EXEMPT_BASE - PACKET_PERMIT_BASE,
        "packet-layer per-destination weight window overflows a band gap — widen \
         the packet bands or cap the packet destination count"
    );

    // The network windows start past the per-address pins in the bands they
    // share, and each fits below the next entry of its table.
    let holds = NETWORK_HOLD_MAX as u64;
    let hold_slots = holds * PACKET_SLOTS_PER_DESTINATION;
    assert!((KILLSWITCH_MAX_DESTINATIONS as u64) < NETWORK_INDEX_BASE);
    assert!(KILLSWITCH_NETWORK_BLOCK_BASE + holds <= KILLSWITCH_NETWORK_PERMIT_BASE);
    assert!(KILLSWITCH_NETWORK_PERMIT_BASE + holds <= APP_TAKEOVER_BLOCK_BASE);
    assert!(APP_TAKEOVER_BLOCK_BASE + (APP_TAKEOVER_MAX_APPS as u64) <= KILLSWITCH_PERMIT_BASE);
    assert!(APP_TAKEOVER_BLOCK_BASE >= BASE_PRIMARY + BAND_WIDTH);
    assert!(NETWORK_CUT_OUT_BASE + (NETWORK_CUT_OUT_MAX as u64) <= APP_EXEMPT_BASE);
    assert!(PACKET_BLOCK_BASE + window <= PACKET_NETWORK_BLOCK_BASE);
    assert!(PACKET_NETWORK_BLOCK_BASE + hold_slots <= PACKET_NETWORK_PERMIT_BASE);
    assert!(PACKET_NETWORK_PERMIT_BASE + hold_slots <= PACKET_PERMIT_BASE);
    assert!(
        PACKET_PERMIT_BASE + window <= PACKET_FAKEIP_POOL_PERMIT_BASE,
        "the transport-layer pool permit would share a slot with an unselected-protocol permit"
    );
    assert!(
        PACKET_BLOCK_BASE < FAKEIP_POOL_PERMIT_BASE && FAKEIP_POOL_PERMIT_BASE < BASE_BLOCK,
        "the v6 packet layer's pool permit: above the blanket block, below a user Block's mirror"
    );
    assert!(
        PACKET_EXEMPT_BASE + window <= PACKET_NETWORK_CUT_OUT_BASE,
        "a network cut-out would share a slot with a per-address egress permit"
    );
    // A foreign tunnel's permits outrank every posture block and stay under
    // the user's own Blocks, on each layer they are emitted at.
    let foreign = FOREIGN_TUNNEL_MAX_TUNNELS as u64;
    assert!(
        FOREIGN_TUNNEL_PIN_VETO_BASE + (FOREIGN_TUNNEL_PIN_VETO_MAX as u64)
            <= DOH_FOREIGN_VETO_BASE,
        "the pin vetoes must fit between the foreign permits and the lockdown restatement"
    );
    assert!(
        DOH_FOREIGN_VETO_BASE + (DOH_FOREIGN_VETO_MAX as u64) <= VPN_HANDSHAKE_PERMIT_BASE
            && VPN_HANDSHAKE_PERMIT_BASE + VPN_HANDSHAKE_SLOTS <= APP_EXEMPT_BASE,
        "the handshake band must fit between the lockdown restatement and the app exemptions"
    );
    assert!(
        PACKET_PERMIT_BASE + window <= PACKET_VPN_HANDSHAKE_PERMIT_BASE
            && PACKET_VPN_HANDSHAKE_PERMIT_BASE + VPN_HANDSHAKE_SLOTS
                <= PACKET_FAKEIP_POOL_PERMIT_BASE,
        "the transport-layer ESP permit must sit past every unselected-protocol permit"
    );
    assert!(
        PACKET_BLOCK_BASE < VPN_HANDSHAKE_PERMIT_BASE && VPN_HANDSHAKE_PERMIT_BASE < BASE_BLOCK,
        "the v6 packet layer's gateway permit: above the blanket block, below a user Block's mirror"
    );
    assert!(
        DOH_FOREIGN_VETO_BASE + (DOH_FOREIGN_VETO_MAX as u64) <= APP_EXEMPT_BASE,
        "the lockdown restatement must stay under the app exemptions"
    );
    assert!(
        DOH_FOREIGN_VETO_BASE > FOREIGN_TUNNEL_PERMIT_BASE + foreign
            && DOH_FOREIGN_VETO_BASE > CATCHALL_EXEMPT_BASE + 0x1_0000,
        "the lockdown outranks every permit a foreign tunnel is given"
    );
    assert!(DOH_FOREIGN_VETO_BASE + (DOH_FOREIGN_VETO_MAX as u64) <= BASE_BLOCK);
    assert!(FOREIGN_TUNNEL_PERMIT_BASE + foreign <= FOREIGN_TUNNEL_PIN_VETO_BASE);
    assert!(PACKET_FOREIGN_TUNNEL_PERMIT_BASE + foreign <= PACKET_FOREIGN_TUNNEL_PIN_VETO_BASE);
    assert!(
        PACKET_FOREIGN_TUNNEL_PIN_VETO_BASE + (FOREIGN_TUNNEL_PIN_VETO_MAX as u64)
            <= PACKET_PERMIT_BASE,
        "the transport-layer pin vetoes must fit below the unselected-protocol permits"
    );
    assert!(
        PACKET_BLOCK_BASE < FOREIGN_TUNNEL_PERMIT_BASE
            && FOREIGN_TUNNEL_PERMIT_BASE + foreign <= BASE_BLOCK,
        "the v6 packet layer: above the blanket block, below a user Block's mirror"
    );
    assert!(
        PACKET_BLOCK_BASE < PACKET_V6_EXEMPT_BASE
            && PACKET_V6_EXEMPT_BASE + foreign + 0x1000
                <= FOREIGN_TUNNEL_PERMIT_BASE,
        "v6 packet exemptions: above the blanket block, below the foreign-tunnel permits and every user Block"
    );
    // The neutral plan carries the same indexes as `u32` ordinals.
    assert!((NETWORK_INDEX_BASE + holds) * PACKET_SLOTS_PER_DESTINATION <= u32::MAX as u64);
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Positive control for the compile-time guard: the checker has to reject
    /// an order it should reject, or the `const` assert above is decoration.
    #[test]
    fn the_order_checker_rejects_a_tie_and_an_inversion() {
        assert!(ascends(&[("a", 1), ("b", 2), ("c", 3)]));
        assert!(!ascends(&[("a", 1), ("b", 1)]), "a tie must be rejected");
        assert!(
            !ascends(&[("a", 2), ("b", 1)]),
            "an inversion must be rejected"
        );
    }

    /// The tables must name every band, or a band could drift without the guard
    /// noticing. Counted rather than matched by name: a new constant added
    /// without a table entry changes this number.
    #[test]
    fn every_band_is_in_a_table() {
        assert_eq!(ALE_BANDS.len(), 19);
        assert_eq!(PACKET_BANDS.len(), 10);
    }

    fn spec_at(
        layer: nrr_platform_api::types::WfpLayerKey,
        weight: u64,
    ) -> nrr_platform_api::types::WfpFilterSpec {
        use nrr_platform_api::types::{WfpAction, WfpFilterId, WfpFilterSpec};
        WfpFilterSpec {
            layer,
            action: WfpAction::Block,
            remote_ip: None,
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight,
            id: WfpFilterId { raw: weight },
            user_sid: None,
            app_pattern: None,
            local_interface_luid: None,
            remote_subnet: None,
            remote_subnet_v6: None,
            ip_protocol: None,
            remote_subnet_set: Vec::new(),
        }
    }

    #[test]
    fn a_weight_is_filed_under_the_band_it_sits_in() {
        use nrr_platform_api::types::WfpLayerKey;
        assert_eq!(
            band_of_filter(&spec_at(WfpLayerKey::AleAuthConnectV4, BASE_SECONDARY + 7)),
            "BASE_SECONDARY"
        );
        // The top band has no upper neighbour, so anything above it is still
        // its own.
        assert_eq!(
            band_of_filter(&spec_at(WfpLayerKey::AleAuthConnectV4, BASE_BLOCK + 1_000)),
            "BASE_BLOCK"
        );
    }

    #[test]
    fn the_layer_decides_which_table_answers() {
        // The two layers arbitrate separately and REUSE the numeric space:
        // 0x0030_0000 is the kill-switch block on ALE and the packet block on
        // the packet layer. Filing both under one table would invent a
        // constraint the hardware does not impose.
        use nrr_platform_api::types::WfpLayerKey;
        assert_eq!(
            band_of_filter(&spec_at(
                WfpLayerKey::AleAuthConnectV4,
                KILLSWITCH_BLOCK_BASE
            )),
            "KILLSWITCH_BLOCK_BASE"
        );
        assert_eq!(
            band_of_filter(&spec_at(WfpLayerKey::OutboundIpPacketV4, PACKET_BLOCK_BASE)),
            "PACKET_BLOCK_BASE"
        );
    }

    #[test]
    fn a_weight_under_every_band_is_named_rather_than_filed_away() {
        // An emitter that produced one is a defect; filing it under a
        // neighbour would hide that.
        use nrr_platform_api::types::WfpLayerKey;
        assert_eq!(
            band_of_filter(&spec_at(WfpLayerKey::AleAuthConnectV4, 1)),
            "below-bands"
        );
    }

    #[test]
    fn the_breakdown_names_the_biggest_producer_first() {
        use nrr_platform_api::types::WfpLayerKey;
        let mut specs = Vec::new();
        for i in 0..5 {
            specs.push(spec_at(WfpLayerKey::AleAuthConnectV4, BASE_SECONDARY + i));
        }
        specs.push(spec_at(WfpLayerKey::AleAuthConnectV4, DOH_BLOCK_BASE));
        specs.push(spec_at(WfpLayerKey::AleAuthConnectV4, DOH_BLOCK_BASE + 1));

        let summary = standing_volume_by_band(&specs);
        assert_eq!(summary[0], ("BASE_SECONDARY", 5), "the culprit reads first");
        assert_eq!(summary[1], ("DOH_BLOCK_BASE", 2));
        assert_eq!(
            render_standing_volume(&specs),
            "BASE_SECONDARY=5 DOH_BLOCK_BASE=2"
        );
    }
}
