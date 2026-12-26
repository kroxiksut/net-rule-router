//! Linux mechanism for the route tables and the policy rules that pick one:
//! rtnetlink.
//!
//! The kernel's own interface for reading and changing routes — the same one
//! `ip route` drives. We already speak it in [`crate::network_change`] (an
//! `AF_NETLINK`/`NETLINK_ROUTE` socket subscribed to the change feed), so this
//! adds the request/response half rather than a new dependency: no async
//! runtime, no `iproute2` on the host, and errors arrive as kernel error codes
//! instead of text to parse.
//!
//! ## Shape of the module
//!
//! Message ENCODING and DUMP PARSING are pure functions over byte slices, so
//! they compile and are tested on every host, Windows included. Only the socket
//! round-trip is `cfg(target_os = "linux")`. That split is what let this land
//! with real tests rather than "it compiles".
//!
//! ## `is_ours`
//!
//! Always reported as `false`, exactly as the Windows FFI does: the caller
//! recognises its rows by the signature it writes (metric, shape, main table).
//! A route protocol number would be a tempting shortcut and a wrong one, since
//! nothing stops another program from using the same value.

#![allow(unsafe_code)]
// The socket half has no caller off Linux; the encoder/parser below still
// compiles and is still tested there.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nrr_platform_api::dns::AddressFamily;
use nrr_platform_api::enforcement::RouteTableRef;
use nrr_platform_api::error::PlatformError;
#[cfg(target_os = "linux")]
use nrr_platform_api::own_route_writes::{process_route_writes, RouteChangeKey};
use nrr_platform_api::types::RouteEntry;

// ── Wire constants (uapi: linux/netlink.h, linux/rtnetlink.h) ────────────────

/// `struct nlmsghdr`: length, type, flags, sequence, port id.
const NLMSG_HEADER_LEN: usize = 16;
/// `struct rtmsg`, which follows the header on every route message.
const RTMSG_LEN: usize = 12;
/// `struct rtattr` header: length + type.
const RTATTR_HEADER_LEN: usize = 4;
/// Netlink pads every message and attribute to a 4-byte boundary.
const NLMSG_ALIGNMENT: usize = 4;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
/// `NLM_F_ROOT | NLM_F_MATCH` — "dump everything matching".
const NLM_F_DUMP: u16 = 0x0100 | 0x0200;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;

const AF_INET_U8: u8 = 2;
/// `AF_INET6` as the kernel spells it in `rtmsg.rtm_family`.
const AF_INET6_U8: u8 = 10;

/// Read a route attribute payload as an address of `family`. `None` when the
/// payload width does not match the family the message declared — a mismatch is
/// not our address, and guessing from the width alone would let a v4 gateway
/// attribute be read into a v6 route.
fn address_from_attr(payload: &[u8], family: AddressFamily) -> Option<IpAddr> {
    match family {
        AddressFamily::Ipv4 => <[u8; 4]>::try_from(payload)
            .ok()
            .map(|o| IpAddr::V4(Ipv4Addr::from(o))),
        AddressFamily::Ipv6 => <[u8; 16]>::try_from(payload)
            .ok()
            .map(|o| IpAddr::V6(Ipv6Addr::from(o))),
    }
}

/// `RT_TABLE_MAIN`. The table every ordinary route lives in.
const RT_TABLE_MAIN: u8 = 254;
/// `RTPROT_STATIC` — "an administrator added this". The same intent as the
/// Windows side's `MIB_IPPROTO_NETMGMT`, and just as much a hint rather than an
/// identity.
const RTPROT_STATIC: u8 = 4;
/// `RT_SCOPE_UNIVERSE` — the destination is somewhere beyond this box.
const RT_SCOPE_UNIVERSE: u8 = 0;
/// `RTN_UNICAST`.
const RTN_UNICAST: u8 = 1;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const RTA_UID: u16 = 25;

/// Round `value` up to the netlink alignment.
const fn align(value: usize) -> usize {
    value.div_ceil(NLMSG_ALIGNMENT) * NLMSG_ALIGNMENT
}

// ── Encoding (pure) ──────────────────────────────────────────────────────────

/// Which table number a neutral [`RouteTableRef`] names.
///
/// `Principal` has no number until per-user routing assigns one, and inventing
/// `main` for it would silently write a user's route into everybody's table —
/// so it refuses instead.
fn table_number(table: &RouteTableRef) -> Result<u32, PlatformError> {
    match table {
        RouteTableRef::Main => Ok(u32::from(RT_TABLE_MAIN)),
        RouteTableRef::Tagged(n) => Ok(*n),
        RouteTableRef::Principal(_) => Err(PlatformError::NotSupported {
            reason: "per-principal routing tables are not assigned yet; \
                     writing this route into the main table would apply it to every user",
        }),
    }
}

/// Append one `struct rtattr` with a payload, padded to the alignment.
fn push_attr(buffer: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let len = RTATTR_HEADER_LEN + payload.len();
    buffer.extend_from_slice(&(len as u16).to_ne_bytes());
    buffer.extend_from_slice(&attr_type.to_ne_bytes());
    buffer.extend_from_slice(payload);
    buffer.resize(align(buffer.len()), 0);
}

/// Encode `RTM_NEWROUTE` / `RTM_DELROUTE` for one entry.
///
/// `sequence` is echoed by the kernel in its `NLMSG_ERROR` reply, which is how
/// the round-trip below knows the acknowledgement belongs to this request.
pub(crate) fn encode_route_mutation(
    message_type: u16,
    entry: &RouteEntry,
    sequence: u32,
) -> Result<Vec<u8>, PlatformError> {
    let table = table_number(&entry.table)?;
    // A mismatched pair is our own planning bug, and the kernel would answer a
    // confusing EINVAL; say what is actually wrong instead.
    if entry.family().is_none() {
        return Err(PlatformError::StateCorrupted {
            detail: format!(
                "route destination {} and next hop {} are different address families",
                entry.destination, entry.next_hop
            ),
        });
    }
    let (family_byte, dst_octets, gw_octets) = match (entry.destination, entry.next_hop) {
        (IpAddr::V4(d), nh) => (
            AF_INET_U8,
            d.octets().to_vec(),
            match nh {
                IpAddr::V4(g) => g.octets().to_vec(),
                IpAddr::V6(_) => Vec::new(),
            },
        ),
        (IpAddr::V6(d), nh) => (
            AF_INET6_U8,
            d.octets().to_vec(),
            match nh {
                IpAddr::V6(g) => g.octets().to_vec(),
                IpAddr::V4(_) => Vec::new(),
            },
        ),
    };
    let max_prefix = entry.max_prefix_length();
    if entry.prefix_length > max_prefix {
        return Err(PlatformError::StateCorrupted {
            detail: format!(
                "route carries prefix length {}, wider than /{max_prefix} allows",
                entry.prefix_length
            ),
        });
    }

    let mut body = Vec::with_capacity(96);
    // struct rtmsg
    body.push(family_byte); // rtm_family
    body.push(entry.prefix_length); // rtm_dst_len
    body.push(0); // rtm_src_len
    body.push(0); // rtm_tos
                  // A table number above 255 does not fit the byte; the kernel then reads
                  // RTA_TABLE and expects RT_TABLE_UNSPEC here.
    body.push(if table <= u32::from(u8::MAX) {
        table as u8
    } else {
        0
    });
    body.push(RTPROT_STATIC); // rtm_protocol
    body.push(RT_SCOPE_UNIVERSE); // rtm_scope
    body.push(RTN_UNICAST); // rtm_type
    body.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags
    debug_assert_eq!(body.len(), RTMSG_LEN);

    push_attr(&mut body, RTA_DST, &dst_octets);
    // An unspecified next hop is an on-link route: the attribute must be absent
    // rather than zero, or the kernel routes to the unspecified address. This is
    // the only form available out of a tunnel that carries no address of the
    // family at all, which is how IPv6 leaves most VPN interfaces.
    if !entry.next_hop.is_unspecified() && !gw_octets.is_empty() {
        push_attr(&mut body, RTA_GATEWAY, &gw_octets);
    }
    push_attr(&mut body, RTA_OIF, &entry.interface_index.to_ne_bytes());
    push_attr(&mut body, RTA_PRIORITY, &entry.metric.to_ne_bytes());
    if table > u32::from(u8::MAX) {
        push_attr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    }

    let flags = match message_type {
        RTM_NEWROUTE => NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        _ => NLM_F_REQUEST | NLM_F_ACK,
    };
    Ok(frame(message_type, flags, sequence, &body))
}

/// Encode the `RTM_GETROUTE` dump request.
fn encode_route_dump(sequence: u32) -> Vec<u8> {
    let mut body = vec![0u8; RTMSG_LEN];
    // AF_UNSPEC dumps BOTH families. Asking for one means never seeing the
    // routes we install in the other — and a route we cannot see is a route we
    // can never take back.
    body[0] = 0; // rtm_family = AF_UNSPEC
    frame(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, sequence, &body)
}

fn encode_destination_lookup(destination: IpAddr, sequence: u32) -> Vec<u8> {
    let mut body = vec![0u8; RTMSG_LEN];
    let address = match destination {
        IpAddr::V4(ip) => {
            body[0] = AF_INET_U8;
            body[1] = 32;
            ip.octets().to_vec()
        }
        IpAddr::V6(ip) => {
            body[0] = AF_INET6_U8;
            body[1] = 128;
            ip.octets().to_vec()
        }
    };
    push_attr(&mut body, RTA_DST, &address);
    frame(RTM_GETROUTE, NLM_F_REQUEST, sequence, &body)
}

fn encode_principal_destination_lookup(destination: IpAddr, sequence: u32, uid: u32) -> Vec<u8> {
    let request = encode_destination_lookup(destination, sequence);
    let mut body = request[NLMSG_HEADER_LEN..].to_vec();
    push_attr(&mut body, RTA_UID, &uid.to_ne_bytes());
    frame(RTM_GETROUTE, NLM_F_REQUEST, sequence, &body)
}

/// Accept exactly one complete unicast route reply to this lookup.
fn lookup_interface(datagram: &[u8], sequence: u32, family: AddressFamily) -> Option<u32> {
    if datagram.len() < NLMSG_HEADER_LEN + RTMSG_LEN || datagram.len() > 32 * 1024 {
        return None;
    }
    let length = u32::from_ne_bytes(datagram[0..4].try_into().ok()?) as usize;
    let kind = u16::from_ne_bytes(datagram[4..6].try_into().ok()?);
    let flags = u16::from_ne_bytes(datagram[6..8].try_into().ok()?);
    let seq = u32::from_ne_bytes(datagram[8..12].try_into().ok()?);
    if length != datagram.len()
        || kind != RTM_NEWROUTE
        || flags & (NLM_F_DUMP | 2) != 0
        || seq != sequence
    {
        return None;
    }
    let body = &datagram[NLMSG_HEADER_LEN..length];
    let (expected, max_prefix, address_len) = match family {
        AddressFamily::Ipv4 => (AF_INET_U8, 32, 4),
        AddressFamily::Ipv6 => (AF_INET6_U8, 128, 16),
    };
    if body[0] != expected || body[1] > max_prefix {
        return None;
    }
    let mut offset = RTMSG_LEN;
    let mut saw_oif = false;
    let mut saw_destination = false;
    while offset < body.len() {
        if body.len() - offset < RTATTR_HEADER_LEN {
            return None;
        }
        let len = u16::from_ne_bytes([body[offset], body[offset + 1]]) as usize;
        let kind = u16::from_ne_bytes([body[offset + 2], body[offset + 3]]);
        if len < RTATTR_HEADER_LEN || len > body.len() - offset || align(len) > body.len() - offset
        {
            return None;
        }
        // A multipath or nexthop-object route is not a single observed OIF.
        if kind == 9 || kind == 30 {
            return None;
        }
        if kind == RTA_DST {
            if saw_destination || len != RTATTR_HEADER_LEN + address_len {
                return None;
            }
            saw_destination = true;
        }
        if kind == RTA_OIF {
            if saw_oif || len != RTATTR_HEADER_LEN + 4 {
                return None;
            }
            saw_oif = true;
        }
        offset += align(len);
    }
    let index = parse_route_message(body)?.interface_index;
    (saw_oif && index != 0).then_some(index)
}

/// Exercise the production reply parser with bounded arbitrary netlink bytes.
#[cfg(feature = "fuzzing")]
pub fn fuzz_lookup_interface(data: &[u8]) {
    let _ = lookup_interface(data, 1, AddressFamily::Ipv4);
    let _ = lookup_interface(data, 1, AddressFamily::Ipv6);
}

/// Prepend the netlink header to a message body.
fn frame(message_type: u16, flags: u16, sequence: u32, body: &[u8]) -> Vec<u8> {
    let total = NLMSG_HEADER_LEN + body.len();
    let mut out = Vec::with_capacity(align(total));
    out.extend_from_slice(&(total as u32).to_ne_bytes());
    out.extend_from_slice(&message_type.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&sequence.to_ne_bytes());
    // Port id 0 — the kernel fills in ours.
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(body);
    out.resize(align(out.len()), 0);
    out
}

// ── Dump parsing (pure) ──────────────────────────────────────────────────────

/// What one parsed datagram carried.
#[derive(Debug, Default, PartialEq, Eq)]
struct DumpChunk {
    routes: Vec<RouteEntry>,
    /// The kernel signalled `NLMSG_DONE` — the dump is complete.
    done: bool,
    /// `NLMSG_ERROR` with a non-zero code, as a negative errno.
    error: Option<i32>,
}

/// Walk one received datagram, collecting routes.
fn parse_dump_chunk(datagram: &[u8]) -> DumpChunk {
    let mut chunk = DumpChunk::default();
    let (done, error) = walk_datagram(datagram, |message_type, body| {
        if message_type == RTM_NEWROUTE {
            if let Some(route) = parse_route_message(body) {
                chunk.routes.push(route);
            }
        }
    });
    chunk.done = done;
    chunk.error = error;
    chunk
}

/// Hand every message of one received datagram to `on_message`; returns
/// whether `NLMSG_DONE` was seen and the kernel's negative errno, if any.
///
/// One `recv` can hold several messages back to back, each padded to a 4-byte
/// boundary. A malformed or truncated length ends the walk rather than looping:
/// a bad frame costs the rest of that datagram, not the thread.
fn walk_datagram(datagram: &[u8], mut on_message: impl FnMut(u16, &[u8])) -> (bool, Option<i32>) {
    let mut offset = 0usize;
    while offset + NLMSG_HEADER_LEN <= datagram.len() {
        let length = u32::from_ne_bytes([
            datagram[offset],
            datagram[offset + 1],
            datagram[offset + 2],
            datagram[offset + 3],
        ]) as usize;
        if length < NLMSG_HEADER_LEN || offset + length > datagram.len() {
            return (false, None);
        }
        let message_type = u16::from_ne_bytes([datagram[offset + 4], datagram[offset + 5]]);
        let body = &datagram[offset + NLMSG_HEADER_LEN..offset + length];
        match message_type {
            NLMSG_DONE => return (true, None),
            NLMSG_ERROR => {
                // `struct nlmsgerr` opens with the negative errno.
                if body.len() >= 4 {
                    let code = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    if code != 0 {
                        return (false, Some(code));
                    }
                }
            }
            other => on_message(other, body),
        }
        offset += align(length);
    }
    (false, None)
}

/// Parse one `RTM_NEWROUTE` body into a neutral [`RouteEntry`].
///
/// `None` for anything that is not an ordinary IPv4 unicast route we could act
/// on — a v6 row, a truncated body, or a route with no output interface.
pub(crate) fn parse_route_message(body: &[u8]) -> Option<RouteEntry> {
    let family = match body.first() {
        Some(&AF_INET_U8) => AddressFamily::Ipv4,
        Some(&AF_INET6_U8) => AddressFamily::Ipv6,
        _ => return None,
    };
    if body.len() < RTMSG_LEN {
        return None;
    }
    let prefix_length = body[1];
    let table_byte = body[4];
    let route_type = body[7];
    if route_type != RTN_UNICAST {
        return None;
    }

    let (mut destination, mut next_hop) = match family {
        AddressFamily::Ipv4 => (
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ),
        AddressFamily::Ipv6 => (
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ),
    };
    let mut interface_index: Option<u32> = None;
    let mut metric = 0u32;
    let mut table = u32::from(table_byte);

    let mut offset = RTMSG_LEN;
    while offset + RTATTR_HEADER_LEN <= body.len() {
        let len = u16::from_ne_bytes([body[offset], body[offset + 1]]) as usize;
        let attr_type = u16::from_ne_bytes([body[offset + 2], body[offset + 3]]);
        if len < RTATTR_HEADER_LEN || offset + len > body.len() {
            break;
        }
        let payload = &body[offset + RTATTR_HEADER_LEN..offset + len];
        match attr_type {
            // The attribute width is what says which family the address is;
            // a payload of the wrong width for this message is not our address.
            RTA_DST => {
                if let Some(addr) = address_from_attr(payload, family) {
                    destination = addr;
                }
            }
            RTA_GATEWAY => {
                if let Some(addr) = address_from_attr(payload, family) {
                    next_hop = addr;
                }
            }
            RTA_OIF if payload.len() == 4 => {
                interface_index = Some(u32::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]));
            }
            RTA_PRIORITY if payload.len() == 4 => {
                metric = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            }
            RTA_TABLE if payload.len() == 4 => {
                table = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            }
            _ => {}
        }
        offset += align(len);
    }

    Some(RouteEntry {
        destination,
        prefix_length,
        next_hop,
        interface_index: interface_index?,
        metric,
        // Never on the wire — see the module doc.
        is_ours: false,
        table: if table == u32::from(RT_TABLE_MAIN) {
            RouteTableRef::Main
        } else {
            RouteTableRef::Tagged(table)
        },
    })
}

// ── FIB rules: the selectors of policy routing (pure) ────────────────────────

const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
/// `struct fib_rule_hdr`: family, dst_len, src_len, tos, table, two reserved
/// bytes, action, flags.
const FIB_RULE_HDR_LEN: usize = 12;
/// `FR_ACT_TO_TBL` — look up a table.
const FR_ACT_TO_TBL: u8 = 1;
/// `FIB_RULE_INVERT` in `fib_rule_hdr.flags`.
const FIB_RULE_INVERT: u32 = 0x2;
const FRA_PRIORITY: u16 = 6;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_UID_RANGE: u16 = 20;
const FRA_IIFNAME: u16 = 3;
/// The ingress device a locally originated packet's lookup carries; a
/// forwarded one carries the device it came in on.
const LOCAL_ORIGIN_IIF: &[u8] = b"lo\0";
/// Attributes that narrow a rule beyond a uid (addresses, interfaces, marks,
/// ports, a goto); ours carry none of them but `iif lo`.
const FRA_NARROWING: [u16; 14] = [1, 2, 3, 4, 10, 11, 12, 13, 16, 17, 19, 22, 23, 24];

/// One policy-routing rule as the kernel holds it: in its family, traffic of
/// `uid_range` looks up `table` at `priority`, ignoring answers no longer than
/// `suppress_prefixlen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct FibRule {
    pub ipv6: bool,
    pub priority: u32,
    pub table: u32,
    /// `None` selects every user — never a rule we write.
    pub uid_range: Option<(u32, u32)>,
    pub suppress_prefixlen: Option<u8>,
    /// Locally originated traffic only (`iif lo`): a packet the kernel
    /// forwards for a container or a guest is looked up as uid 0 and would
    /// otherwise take the service accounts' table.
    pub iif_lo: bool,
    /// The rule also matches on something else (a mark, an interface, an
    /// address, an inversion), so it is somebody else's whatever its priority.
    pub narrowed: bool,
    /// `not iif lo` and nothing else: what the machine forwards for containers
    /// and guests. Carries no uid range.
    pub forwarded: bool,
}

/// Encode `RTM_NEWRULE` / `RTM_DELRULE` for one rule.
fn encode_rule_mutation(message_type: u16, rule: &FibRule, sequence: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    body.push(if rule.ipv6 { AF_INET6_U8 } else { AF_INET_U8 });
    body.extend_from_slice(&[0, 0, 0]); // dst_len, src_len, tos
                                        // As for routes: a table beyond a byte travels in FRA_TABLE alone.
    body.push(u8::try_from(rule.table).unwrap_or(0));
    body.extend_from_slice(&[0, 0]);
    body.push(FR_ACT_TO_TBL);
    body.extend_from_slice(&0u32.to_ne_bytes());
    debug_assert_eq!(body.len(), FIB_RULE_HDR_LEN);
    push_attr(&mut body, FRA_PRIORITY, &rule.priority.to_ne_bytes());
    push_attr(&mut body, FRA_TABLE, &rule.table.to_ne_bytes());
    if let Some(length) = rule.suppress_prefixlen {
        push_attr(
            &mut body,
            FRA_SUPPRESS_PREFIXLEN,
            &u32::from(length).to_ne_bytes(),
        );
    }
    if let Some((first, last)) = rule.uid_range {
        let mut range = [0u8; 8];
        range[..4].copy_from_slice(&first.to_ne_bytes());
        range[4..].copy_from_slice(&last.to_ne_bytes());
        push_attr(&mut body, FRA_UID_RANGE, &range);
    }
    if rule.iif_lo || rule.forwarded {
        push_attr(&mut body, FRA_IIFNAME, LOCAL_ORIGIN_IIF);
    }
    if rule.forwarded {
        body[8..12].copy_from_slice(&FIB_RULE_INVERT.to_ne_bytes());
    }
    let flags = match message_type {
        RTM_NEWRULE => NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        _ => NLM_F_REQUEST | NLM_F_ACK,
    };
    frame(message_type, flags, sequence, &body)
}

/// Encode the `RTM_GETRULE` dump request; `AF_UNSPEC` returns both families.
fn encode_rule_dump(sequence: u32) -> Vec<u8> {
    frame(
        RTM_GETRULE,
        NLM_F_REQUEST | NLM_F_DUMP,
        sequence,
        &[0u8; FIB_RULE_HDR_LEN],
    )
}

/// Parse one `RTM_NEWRULE` body. `None` for a family we do not route or a
/// rule that does not look up a table.
fn parse_rule_message(body: &[u8]) -> Option<FibRule> {
    if body.len() < FIB_RULE_HDR_LEN {
        return None;
    }
    let ipv6 = match body[0] {
        AF_INET_U8 => false,
        AF_INET6_U8 => true,
        _ => return None,
    };
    if body[7] != FR_ACT_TO_TBL {
        return None;
    }
    let flags = u32::from_ne_bytes([body[8], body[9], body[10], body[11]]);
    let mut rule = FibRule {
        ipv6,
        priority: 0,
        table: u32::from(body[4]),
        uid_range: None,
        suppress_prefixlen: None,
        iif_lo: false,
        narrowed: body[1..4].iter().any(|b| *b != 0),
        forwarded: false,
    };
    let inverted = flags & FIB_RULE_INVERT != 0;
    let word = |p: &[u8]| <[u8; 4]>::try_from(p).ok().map(u32::from_ne_bytes);
    let mut offset = FIB_RULE_HDR_LEN;
    while offset + RTATTR_HEADER_LEN <= body.len() {
        let len = u16::from_ne_bytes([body[offset], body[offset + 1]]) as usize;
        let attr_type = u16::from_ne_bytes([body[offset + 2], body[offset + 3]]);
        if len < RTATTR_HEADER_LEN || offset + len > body.len() {
            break;
        }
        let payload = &body[offset + RTATTR_HEADER_LEN..offset + len];
        match attr_type {
            FRA_PRIORITY => rule.priority = word(payload).unwrap_or(rule.priority),
            FRA_TABLE => rule.table = word(payload).unwrap_or(rule.table),
            // The kernel reports an unset suppression as -1.
            FRA_SUPPRESS_PREFIXLEN => {
                rule.suppress_prefixlen = word(payload).and_then(|v| u8::try_from(v).ok());
            }
            FRA_UID_RANGE if payload.len() == 8 => {
                rule.uid_range = Some((
                    u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]),
                    u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]),
                ));
            }
            // The kernel reports the name NUL-terminated; a trailing NUL is
            // all that may follow it.
            FRA_IIFNAME if payload.strip_suffix(b"\0").unwrap_or(payload) == b"lo" => {
                rule.iif_lo = true;
            }
            other if FRA_NARROWING.contains(&other) => rule.narrowed = true,
            _ => {}
        }
        offset += align(len);
    }
    // An inversion is somebody else's narrowing, unless it is ours: `not iif lo`
    // alone.
    if inverted {
        if rule.iif_lo && !rule.narrowed && rule.uid_range.is_none() {
            rule.iif_lo = false;
            rule.forwarded = true;
        } else {
            rule.narrowed = true;
        }
    }
    Some(rule)
}

/// `FR_ACT_GOTO` — jump to the rule at another priority (`FRA_GOTO`).
const FR_ACT_GOTO: u8 = 2;
const FRA_GOTO: u16 = 17;

/// A rule exactly as dumped, so somebody else's can be put back whole at
/// another priority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawFibRule {
    pub ipv6: bool,
    pub priority: u32,
    /// The priority a `goto` rule jumps to.
    pub goto_target: Option<u32>,
    /// Ours by [`crate::policy_routing::is_our_rule`].
    pub ours: bool,
    /// The table a rule with no selector at all sends everything to; `None`
    /// for a rule that narrows by address, mark, uid or interface.
    pub catch_all_table: Option<u32>,
    pub body: Vec<u8>,
}

fn parse_raw_rule(body: &[u8]) -> Option<RawFibRule> {
    if body.len() < FIB_RULE_HDR_LEN {
        return None;
    }
    let ipv6 = match body[0] {
        AF_INET_U8 => false,
        AF_INET6_U8 => true,
        _ => return None,
    };
    let mut priority = 0;
    let mut jump = 0;
    let mut offset = FIB_RULE_HDR_LEN;
    while offset + RTATTR_HEADER_LEN <= body.len() {
        let len = u16::from_ne_bytes([body[offset], body[offset + 1]]) as usize;
        let attr_type = u16::from_ne_bytes([body[offset + 2], body[offset + 3]]);
        if len < RTATTR_HEADER_LEN || offset + len > body.len() {
            break;
        }
        let word = <[u8; 4]>::try_from(&body[offset + RTATTR_HEADER_LEN..offset + len])
            .ok()
            .map(u32::from_ne_bytes);
        match (attr_type, word) {
            (FRA_PRIORITY, Some(value)) => priority = value,
            (FRA_GOTO, Some(value)) => jump = value,
            _ => {}
        }
        offset += align(len);
    }
    let parsed = parse_rule_message(body);
    let ours = parsed
        .as_ref()
        .is_some_and(crate::policy_routing::is_our_rule);
    let catch_all_table = parsed
        .filter(|r| {
            !r.narrowed
                && r.uid_range.is_none()
                && !r.iif_lo
                && !r.forwarded
                && r.suppress_prefixlen.is_none()
        })
        .map(|r| r.table);
    Some(RawFibRule {
        ipv6,
        priority,
        goto_target: (body[7] == FR_ACT_GOTO).then_some(jump),
        ours,
        catch_all_table,
        body: body.to_vec(),
    })
}

/// `body` with its priority set to `priority`, every other attribute kept.
fn with_priority(body: &[u8], priority: u32) -> Vec<u8> {
    let mut out = body[..FIB_RULE_HDR_LEN.min(body.len())].to_vec();
    let mut offset = FIB_RULE_HDR_LEN;
    while offset + RTATTR_HEADER_LEN <= body.len() {
        let len = u16::from_ne_bytes([body[offset], body[offset + 1]]) as usize;
        let attr_type = u16::from_ne_bytes([body[offset + 2], body[offset + 3]]);
        if len < RTATTR_HEADER_LEN || offset + len > body.len() {
            break;
        }
        if attr_type != FRA_PRIORITY {
            push_attr(
                &mut out,
                attr_type,
                &body[offset + RTATTR_HEADER_LEN..offset + len],
            );
        }
        offset += align(len);
    }
    push_attr(&mut out, FRA_PRIORITY, &priority.to_ne_bytes());
    out
}

// ── Socket round-trip (Linux only) ───────────────────────────────────────────

/// Observe one unbound route in this process's network namespace and routing
/// context. This is not a lookup for another UID or a packet-enforcement check.
#[cfg(target_os = "linux")]
pub fn observe_unbound_egress(destination: IpAddr) -> Result<std::num::NonZeroU64, PlatformError> {
    observe_egress(destination, None)
}

/// Observe a route lookup with the supplied Linux UID in this network namespace.
/// This does not model socket marks, bindings, or packet filtering.
#[cfg(target_os = "linux")]
pub fn observe_principal_egress(
    destination: IpAddr,
    uid: u32,
) -> Result<std::num::NonZeroU64, PlatformError> {
    observe_egress(destination, Some(uid))
}

#[cfg(target_os = "linux")]
fn observe_egress(
    destination: IpAddr,
    uid: Option<u32>,
) -> Result<std::num::NonZeroU64, PlatformError> {
    let scoped = match destination {
        IpAddr::V4(ip) => ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
    };
    if scoped || destination.is_unspecified() || destination.is_multicast() {
        return Err(PlatformError::NotSupported {
            reason: "unbound route observation requires an ordinary unicast destination",
        });
    }
    let socket = NetlinkRequestSocket::open()?;
    let request = match uid {
        Some(uid) => encode_principal_destination_lookup(destination, socket.sequence, uid),
        None => encode_destination_lookup(destination, socket.sequence),
    };
    // SAFETY: the request buffer is live and its length matches the allocation.
    let sent = unsafe {
        libc::send(
            socket.fd,
            request.as_ptr().cast(),
            request.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if sent < 0 {
        return Err(last_errno("send route lookup"));
    }
    if sent as usize != request.len() {
        return Err(lookup_error("incomplete request"));
    }
    let reply = socket.receive_lookup()?;
    let family = if destination.is_ipv4() {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    };
    let index = lookup_interface(&reply, socket.sequence, family)
        .and_then(|index| std::num::NonZeroU64::new(u64::from(index)))
        .ok_or_else(|| lookup_error("missing or unsupported unicast route"))?;
    Ok(index)
}

#[cfg(target_os = "linux")]
fn lookup_error(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "observe unbound route",
        detail: detail.into(),
    }
}

/// Read the IPv4 route table.
#[cfg(target_os = "linux")]
pub fn get_ipv4_routes() -> Result<Vec<RouteEntry>, PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    socket.send(&encode_route_dump(socket.sequence))?;
    let mut routes = Vec::new();
    loop {
        let datagram = socket.receive()?;
        let chunk = parse_dump_chunk(&datagram);
        if let Some(code) = chunk.error {
            return Err(errno_error("dump the IPv4 route table", code));
        }
        routes.extend(chunk.routes);
        if chunk.done {
            return Ok(routes);
        }
    }
}

/// Add one IPv4 route. An entry that already exists comes back as `EEXIST`,
/// which classifies as [`nrr_platform_api::error::ErrorClass::Conflict`] —
/// the same signal the Windows backend raises for a duplicate.
#[cfg(target_os = "linux")]
pub fn add_ipv4_route(entry: &RouteEntry) -> Result<(), PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    let message = encode_route_mutation(RTM_NEWROUTE, entry, socket.sequence)?;
    process_route_writes().noted(RouteChangeKey::of(entry, false), || {
        socket.send(&message)?;
        socket.expect_ack("add an IPv4 route")
    })
}

/// Delete one IPv4 route. A route that is already gone comes back as `ENOENT`,
/// which classifies as [`nrr_platform_api::error::ErrorClass::Idempotent`] —
/// deleting what is not there is success for a reconcile.
#[cfg(target_os = "linux")]
pub fn delete_ipv4_route(entry: &RouteEntry) -> Result<(), PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    let message = encode_route_mutation(RTM_DELROUTE, entry, socket.sequence)?;
    process_route_writes().noted(RouteChangeKey::of(entry, true), || {
        socket.send(&message)?;
        socket.expect_ack("delete an IPv4 route")
    })
}

/// Read every policy-routing rule, both families.
#[cfg(target_os = "linux")]
pub(crate) fn get_fib_rules() -> Result<Vec<FibRule>, PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    socket.send(&encode_rule_dump(socket.sequence))?;
    let mut rules = Vec::new();
    loop {
        let datagram = socket.receive()?;
        let (done, error) = walk_datagram(&datagram, |message_type, body| {
            if message_type == RTM_NEWRULE {
                rules.extend(parse_rule_message(body));
            }
        });
        if let Some(code) = error {
            return Err(errno_error("dump the policy routing rules", code));
        }
        if done {
            return Ok(rules);
        }
    }
}

/// Add one policy-routing rule.
#[cfg(target_os = "linux")]
pub(crate) fn add_fib_rule(rule: &FibRule) -> Result<(), PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    socket.send(&encode_rule_mutation(RTM_NEWRULE, rule, socket.sequence))?;
    socket.expect_ack("add a policy routing rule")
}

/// Delete one policy-routing rule; `ENOENT` when it is already gone.
#[cfg(target_os = "linux")]
pub(crate) fn delete_fib_rule(rule: &FibRule) -> Result<(), PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    socket.send(&encode_rule_mutation(RTM_DELRULE, rule, socket.sequence))?;
    socket.expect_ack("delete a policy routing rule")
}

/// Every policy-routing rule exactly as dumped, both families.
#[cfg(target_os = "linux")]
pub(crate) fn get_raw_fib_rules() -> Result<Vec<RawFibRule>, PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    socket.send(&encode_rule_dump(socket.sequence))?;
    let mut rules = Vec::new();
    loop {
        let datagram = socket.receive()?;
        let (done, error) = walk_datagram(&datagram, |message_type, body| {
            if message_type == RTM_NEWRULE {
                rules.extend(parse_raw_rule(body));
            }
        });
        if let Some(code) = error {
            return Err(errno_error("dump the policy routing rules", code));
        }
        if done {
            return Ok(rules);
        }
    }
}

/// Put somebody else's rule at `priority`: the copy first, then the original,
/// so the traffic it steers is never left without it. A copy already standing
/// there (an earlier move whose delete failed) counts as made.
#[cfg(target_os = "linux")]
pub(crate) fn move_raw_fib_rule(rule: &RawFibRule, priority: u32) -> Result<(), PlatformError> {
    let socket = NetlinkRequestSocket::open()?;
    socket.send(&frame(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        socket.sequence,
        &with_priority(&rule.body, priority),
    ))?;
    match socket.expect_ack("move a policy routing rule") {
        Err(e) if e.classify() != nrr_platform_api::error::ErrorClass::Conflict => return Err(e),
        _ => {}
    }
    let socket = NetlinkRequestSocket::open()?;
    socket.send(&frame(
        RTM_DELRULE,
        NLM_F_REQUEST | NLM_F_ACK,
        socket.sequence,
        &rule.body,
    ))?;
    match socket.expect_ack("remove a moved policy routing rule") {
        Err(e) if e.classify() != nrr_platform_api::error::ErrorClass::Idempotent => Err(e),
        _ => Ok(()),
    }
}

/// Wrap a kernel errno in the neutral error the port declares.
///
/// The kernel reports it negated; `PlatformError::Errno` carries the positive
/// value, and `classify` turns `EEXIST` into `Conflict` and `ENOENT` into
/// `Idempotent` — the same distinctions the Windows side gets from its Win32
/// codes, which is what keeps an idempotent reconcile idempotent on both.
#[cfg(target_os = "linux")]
fn errno_error(operation: &'static str, negative_errno: i32) -> PlatformError {
    let code = -negative_errno;
    PlatformError::Errno {
        operation,
        code,
        message: std::io::Error::from_raw_os_error(code).to_string(),
    }
}

/// A short-lived `NETLINK_ROUTE` socket for one request/response exchange.
///
/// Deliberately not shared or pooled: a route change happens at human speed,
/// and a per-call socket cannot leak a half-read dump into the next caller.
#[cfg(target_os = "linux")]
struct NetlinkRequestSocket {
    fd: libc::c_int,
    sequence: u32,
}

/// Wraps the current `errno` with the operation that produced it.
///
/// NOT `Transient`: the contract doc on `PlatformError::Errno` says exactly why
/// — collapsing these turns "this route already exists" into an endless retry,
/// and `EPERM` in a container into an endless retry of something that can never
/// succeed. `classify_errno` already knows idempotent from conflict from
/// privilege; it just needs to be given the number.
#[cfg(target_os = "linux")]
fn last_errno(operation: &'static str) -> PlatformError {
    let error = std::io::Error::last_os_error();
    PlatformError::Errno {
        operation,
        code: error.raw_os_error().unwrap_or(0),
        message: error.to_string(),
    }
}

#[cfg(target_os = "linux")]
impl NetlinkRequestSocket {
    /// Wait at most one second for a single kernel lookup reply. Never accept
    /// a truncated datagram or a message from another netlink peer.
    fn receive_lookup(&self) -> Result<Vec<u8>, PlatformError> {
        let mut pollfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pollfd points to one live descriptor record.
        let ready = unsafe { libc::poll(&mut pollfd, 1, 1000) };
        if ready < 0 {
            return Err(last_errno("wait for route lookup"));
        }
        if ready == 0 || pollfd.revents & libc::POLLIN == 0 {
            return Err(lookup_error("route lookup timed out or socket failed"));
        }
        let mut buffer = vec![0u8; 32 * 1024];
        // SAFETY: sockaddr_nl is plain data and both output buffers have the
        // sizes passed to recvfrom.
        let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut sender_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: all pointers refer to live, writable buffers for this call.
        let read = unsafe {
            libc::recvfrom(
                self.fd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                std::ptr::addr_of_mut!(sender).cast(),
                &mut sender_len,
            )
        };
        if read < 0 {
            return Err(last_errno("receive route lookup"));
        }
        if read as usize > buffer.len()
            || sender_len as usize != std::mem::size_of::<libc::sockaddr_nl>()
            || sender.nl_family != libc::AF_NETLINK as libc::sa_family_t
            || sender.nl_pid != 0
        {
            return Err(lookup_error("truncated reply or non-kernel sender"));
        }
        buffer.truncate(read as usize);
        Ok(buffer)
    }

    fn open() -> Result<Self, PlatformError> {
        // SAFETY: three integers in, a descriptor out.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(last_errno("open rtnetlink socket"));
        }
        // SAFETY: `sockaddr_nl` is plain data; zeroed is a valid starting value.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // No multicast groups: this socket asks and listens for its own answer.
        // SAFETY: the address is live for the call and its declared length
        // matches the struct actually passed.
        let rc = unsafe {
            libc::bind(
                fd,
                std::ptr::addr_of!(addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let error = last_errno("bind rtnetlink socket");
            // SAFETY: `fd` is the descriptor just opened and not yet shared.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        Ok(Self {
            fd,
            // Any non-zero value distinguishes our reply from unsolicited
            // traffic; the exchange is one request long, so a constant is
            // enough and keeps the socket reproducible in logs.
            sequence: 1,
        })
    }

    fn send(&self, message: &[u8]) -> Result<(), PlatformError> {
        // SAFETY: `message` is live for the call and its length is its own.
        let sent = unsafe {
            libc::send(
                self.fd,
                message.as_ptr().cast::<libc::c_void>(),
                message.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(last_errno("send rtnetlink request"));
        }
        Ok(())
    }

    /// One datagram. The buffer is generous because a dump packs many routes
    /// per message and a short buffer would truncate rather than split.
    fn receive(&self) -> Result<Vec<u8>, PlatformError> {
        let mut buffer = vec![0u8; 32 * 1024];
        // SAFETY: the buffer is live and its capacity is what we pass.
        let read = unsafe {
            libc::recv(
                self.fd,
                buffer.as_mut_ptr().cast::<libc::c_void>(),
                buffer.len(),
                0,
            )
        };
        if read < 0 {
            return Err(last_errno("read rtnetlink reply"));
        }
        buffer.truncate(read as usize);
        Ok(buffer)
    }

    /// Read the acknowledgement the kernel owes a mutation request.
    fn expect_ack(&self, operation: &'static str) -> Result<(), PlatformError> {
        let datagram = self.receive()?;
        let chunk = parse_dump_chunk(&datagram);
        match chunk.error {
            Some(code) => Err(errno_error(operation, code)),
            // A zero-code `NLMSG_ERROR` IS the acknowledgement.
            None => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for NetlinkRequestSocket {
    fn drop(&mut self) {
        // SAFETY: the descriptor is ours and closed exactly once.
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_lookup_includes_the_requested_uid_for_both_families() {
        for destination in ["192.0.2.1", "2001:db8::1"] {
            let ip = destination.parse().expect("test IP");
            let request = encode_principal_destination_lookup(ip, 9, 1001);
            let uid_attribute = [
                8u16.to_ne_bytes().as_slice(),
                RTA_UID.to_ne_bytes().as_slice(),
                1001u32.to_ne_bytes().as_slice(),
            ]
            .concat();
            assert!(
                request.ends_with(&uid_attribute),
                "route lookup must carry the requesting UID"
            );
            assert_eq!(
                u32::from_ne_bytes(request[..4].try_into().expect("length")) as usize,
                request.len()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a destination and expected interface index from ip route get"]
    fn live_destination_lookup_matches_kernel_route() {
        let destination = std::env::var("NRR_LOOKUP_DESTINATION")
            .expect("destination")
            .parse::<IpAddr>()
            .expect("IP address");
        let expected = std::env::var("NRR_LOOKUP_EXPECTED_INDEX")
            .expect("expected interface")
            .parse::<u64>()
            .expect("interface index");
        let observed = observe_unbound_egress(destination).expect("kernel route");
        assert_eq!(observed.get(), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a destination, UID and expected interface index from ip route get uid"]
    fn live_principal_lookup_matches_kernel_route_for_requested_uid() {
        let destination = std::env::var("NRR_LOOKUP_DESTINATION")
            .expect("destination")
            .parse::<IpAddr>()
            .expect("IP address");
        let uid = std::env::var("NRR_LOOKUP_UID")
            .expect("UID")
            .parse::<u32>()
            .expect("numeric UID");
        let expected = std::env::var("NRR_LOOKUP_EXPECTED_INDEX")
            .expect("expected interface")
            .parse::<u64>()
            .expect("interface index");
        let observed = observe_principal_egress(destination, uid).expect("kernel route for UID");
        assert_eq!(observed.get(), expected);
    }

    #[test]
    fn destination_lookup_encodes_both_families_without_a_dump() {
        for destination in ["192.0.2.1", "2001:db8::1"] {
            let ip: IpAddr = destination.parse().expect("test IP");
            let request = encode_destination_lookup(ip, 9);
            assert_eq!(u16::from_ne_bytes([request[6], request[7]]), NLM_F_REQUEST);
            assert_eq!(
                request[NLMSG_HEADER_LEN + 1],
                if ip.is_ipv4() { 32 } else { 128 }
            );
        }
    }

    #[test]
    fn destination_lookup_rejects_malformed_and_wrong_sequence() {
        assert_eq!(lookup_interface(&[], 9, AddressFamily::Ipv4), None);
        let mut body = encode_route_mutation(RTM_NEWROUTE, &entry(), 9).expect("route fixture");
        body[6..8].copy_from_slice(&0u16.to_ne_bytes());
        assert_eq!(lookup_interface(&body, 8, AddressFamily::Ipv4), None);
        assert_eq!(lookup_interface(&body, 9, AddressFamily::Ipv4), Some(7));
        assert_eq!(lookup_interface(&body, 9, AddressFamily::Ipv6), None);
        assert_eq!(
            lookup_interface(&body[..body.len() - 3], 9, AddressFamily::Ipv4),
            None
        );
    }

    #[test]
    fn destination_lookup_rejects_impossible_prefix_and_ambiguous_destination() {
        let encoded = encode_route_mutation(RTM_NEWROUTE, &entry(), 9).expect("route fixture");
        let mut body = encoded[NLMSG_HEADER_LEN..].to_vec();
        body[1] = 33;
        assert_eq!(
            lookup_interface(&frame(RTM_NEWROUTE, 0, 9, &body), 9, AddressFamily::Ipv4),
            None
        );

        body[1] = 24;
        push_attr(&mut body, RTA_DST, &[10, 20, 30, 0]);
        assert_eq!(
            lookup_interface(&frame(RTM_NEWROUTE, 0, 9, &body), 9, AddressFamily::Ipv4),
            None
        );

        let mut body = encoded[NLMSG_HEADER_LEN..NLMSG_HEADER_LEN + RTMSG_LEN].to_vec();
        push_attr(&mut body, RTA_DST, &[1, 2, 3]);
        body.extend_from_slice(&encoded[NLMSG_HEADER_LEN + RTMSG_LEN + 8..]);
        assert_eq!(
            lookup_interface(&frame(RTM_NEWROUTE, 0, 9, &body), 9, AddressFamily::Ipv4),
            None
        );
    }

    #[test]
    fn ipv6_destination_lookup_rejects_invalid_prefix_and_address_width() {
        let mut route = entry();
        route.destination = IpAddr::V6("2001:db8::1".parse().expect("IPv6 fixture"));
        route.next_hop = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        route.prefix_length = 128;
        let encoded = encode_route_mutation(RTM_NEWROUTE, &route, 9).expect("route fixture");
        let mut body = encoded[NLMSG_HEADER_LEN..].to_vec();
        assert_eq!(
            lookup_interface(&frame(RTM_NEWROUTE, 0, 9, &body), 9, AddressFamily::Ipv6),
            Some(7)
        );
        body[1] = 129;
        assert_eq!(
            lookup_interface(&frame(RTM_NEWROUTE, 0, 9, &body), 9, AddressFamily::Ipv6),
            None
        );
        let mut body = encoded[NLMSG_HEADER_LEN..NLMSG_HEADER_LEN + RTMSG_LEN].to_vec();
        push_attr(&mut body, RTA_DST, &[1, 2, 3, 4]);
        body.extend_from_slice(&encoded[NLMSG_HEADER_LEN + RTMSG_LEN + 20..]);
        assert_eq!(
            lookup_interface(&frame(RTM_NEWROUTE, 0, 9, &body), 9, AddressFamily::Ipv6),
            None
        );
    }

    fn entry() -> RouteEntry {
        RouteEntry {
            destination: IpAddr::V4(Ipv4Addr::new(10, 20, 30, 0)),
            prefix_length: 24,
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
            interface_index: 7,
            metric: 42,
            is_ours: true,
            table: RouteTableRef::Main,
        }
    }

    /// The header the kernel reads first must describe the whole message, or it
    /// silently ignores the request.
    #[test]
    fn an_encoded_mutation_declares_its_own_length() {
        let msg = encode_route_mutation(RTM_NEWROUTE, &entry(), 1).expect("encode");
        let declared = u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize;
        assert_eq!(
            declared,
            msg.len(),
            "declared length must cover the message"
        );
        assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), RTM_NEWROUTE);
        let flags = u16::from_ne_bytes([msg[6], msg[7]]);
        assert!(flags & NLM_F_CREATE != 0, "an add must ask to create");
        assert!(flags & NLM_F_ACK != 0, "we must be told whether it worked");
    }

    /// Round-trip through our own parser: what we encode is what a kernel
    /// message of that shape means.
    #[test]
    fn an_encoded_route_parses_back_to_the_same_entry() {
        let original = entry();
        let msg = encode_route_mutation(RTM_NEWROUTE, &original, 1).expect("encode");
        let parsed = parse_route_message(&msg[NLMSG_HEADER_LEN..]).expect("parse");
        assert_eq!(parsed.destination, original.destination);
        assert_eq!(parsed.prefix_length, original.prefix_length);
        assert_eq!(parsed.next_hop, original.next_hop);
        assert_eq!(parsed.interface_index, original.interface_index);
        assert_eq!(parsed.metric, original.metric);
        assert_eq!(parsed.table, RouteTableRef::Main);
        assert!(
            !parsed.is_ours,
            "ownership is storage-anchored, never on the wire"
        );
    }

    /// The metric and the table are how a restarted service tells its own
    /// network routes from anyone else's, so both survive the kernel's wire
    /// format in either family.
    #[test]
    fn a_network_route_keeps_its_metric_and_table_on_the_wire() {
        let v6: Ipv6Addr = "2001:db8:1::".parse().expect("v6 literal");
        for (destination, prefix_length, next_hop) in [
            (
                IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)),
                16,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ),
            (IpAddr::V6(v6), 48, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        ] {
            let original = RouteEntry {
                destination,
                prefix_length,
                next_hop,
                interface_index: 7,
                metric: 4,
                is_ours: true,
                table: RouteTableRef::Main,
            };
            let msg = encode_route_mutation(RTM_NEWROUTE, &original, 1).expect("encode");
            let parsed = parse_route_message(&msg[NLMSG_HEADER_LEN..]).expect("parse");
            assert_eq!(
                (
                    parsed.destination,
                    parsed.prefix_length,
                    parsed.metric,
                    parsed.table
                ),
                (destination, prefix_length, 4, RouteTableRef::Main)
            );
        }
    }

    /// An on-link route has no gateway, and the attribute must be ABSENT — a
    /// zero gateway would tell the kernel to route to 0.0.0.0.
    #[test]
    fn an_on_link_route_carries_no_gateway_attribute() {
        let mut e = entry();
        e.next_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let msg = encode_route_mutation(RTM_NEWROUTE, &e, 1).expect("encode");
        let body = &msg[NLMSG_HEADER_LEN..];
        let mut offset = RTMSG_LEN;
        let mut saw_gateway = false;
        while offset + RTATTR_HEADER_LEN <= body.len() {
            let len = u16::from_ne_bytes([body[offset], body[offset + 1]]) as usize;
            let attr = u16::from_ne_bytes([body[offset + 2], body[offset + 3]]);
            if len < RTATTR_HEADER_LEN {
                break;
            }
            saw_gateway |= attr == RTA_GATEWAY;
            offset += align(len);
        }
        assert!(!saw_gateway);
        let parsed = parse_route_message(body).expect("parse");
        assert!(parsed.next_hop.is_unspecified());
    }

    /// A table beyond a byte moves into `RTA_TABLE`, and `rtm_table` must then
    /// read as unspecified — otherwise the kernel uses the truncated byte.
    #[test]
    fn a_large_table_number_moves_into_its_own_attribute() {
        let mut e = entry();
        e.table = RouteTableRef::Tagged(1000);
        let msg = encode_route_mutation(RTM_NEWROUTE, &e, 1).expect("encode");
        let body = &msg[NLMSG_HEADER_LEN..];
        assert_eq!(body[4], 0, "rtm_table must be unspecified for a wide table");
        let parsed = parse_route_message(body).expect("parse");
        assert_eq!(parsed.table, RouteTableRef::Tagged(1000));
    }

    /// A per-principal table has no number yet. Falling back to `main` would
    /// apply one user's route to everyone, so encoding refuses.
    #[test]
    fn a_principal_table_refuses_rather_than_defaulting_to_main() {
        let mut e = entry();
        e.table = RouteTableRef::Principal(
            nrr_platform_api::enforcement::UserPrincipal::from_linux_uid(1000),
        );
        assert!(matches!(
            encode_route_mutation(RTM_NEWROUTE, &e, 1),
            Err(PlatformError::NotSupported { .. })
        ));
    }

    /// The dump walker must reach the second message in a datagram: the kernel
    /// packs several per `recv`.
    #[test]
    fn a_dump_chunk_walks_every_message_it_carries() {
        let mut datagram = encode_route_mutation(RTM_NEWROUTE, &entry(), 1).expect("encode");
        let mut second = entry();
        second.destination = IpAddr::V4(Ipv4Addr::new(192, 168, 5, 0));
        second.interface_index = 9;
        datagram.extend(encode_route_mutation(RTM_NEWROUTE, &second, 1).expect("encode"));
        let chunk = parse_dump_chunk(&datagram);
        assert_eq!(chunk.routes.len(), 2);
        assert_eq!(chunk.routes[1].destination, Ipv4Addr::new(192, 168, 5, 0));
        assert_eq!(chunk.routes[1].interface_index, 9);
    }

    /// `NLMSG_DONE` ends the dump; anything after it in the same datagram is
    /// not ours to read.
    #[test]
    fn done_ends_the_walk() {
        let mut datagram = frame(NLMSG_DONE, 0, 1, &[]);
        datagram.extend(encode_route_mutation(RTM_NEWROUTE, &entry(), 1).expect("encode"));
        let chunk = parse_dump_chunk(&datagram);
        assert!(chunk.done);
        assert!(chunk.routes.is_empty());
    }

    /// A truncated length must end the walk instead of looping forever.
    #[test]
    fn a_truncated_message_ends_the_walk_without_hanging() {
        let mut datagram = encode_route_mutation(RTM_NEWROUTE, &entry(), 1).expect("encode");
        let real_len = datagram.len();
        // Claim far more than the datagram holds.
        datagram[0..4].copy_from_slice(&((real_len + 4096) as u32).to_ne_bytes());
        let chunk = parse_dump_chunk(&datagram);
        assert!(chunk.routes.is_empty());
        assert!(!chunk.done);
    }

    /// A non-zero `NLMSG_ERROR` is the kernel refusing, and must not read as an
    /// empty-but-successful dump.
    #[test]
    fn an_error_frame_is_reported_not_swallowed() {
        let mut body = (-17i32).to_ne_bytes().to_vec(); // -EEXIST
        body.extend_from_slice(&[0u8; 16]); // the echoed request header
        let datagram = frame(NLMSG_ERROR, 0, 1, &body);
        let chunk = parse_dump_chunk(&datagram);
        assert_eq!(chunk.error, Some(-17));
    }

    /// A zero-code `NLMSG_ERROR` is the acknowledgement of a successful
    /// mutation — the one case where "error" means "fine".
    #[test]
    fn a_zero_code_error_frame_is_an_acknowledgement() {
        let mut body = 0i32.to_ne_bytes().to_vec();
        body.extend_from_slice(&[0u8; 16]);
        let chunk = parse_dump_chunk(&frame(NLMSG_ERROR, 0, 1, &body));
        assert_eq!(chunk.error, None);
    }

    /// v6 rows share the dump when the kernel is asked broadly; they are not
    /// ours to return through a v4 port.
    #[test]
    fn a_non_v4_route_is_skipped() {
        let mut body = vec![0u8; RTMSG_LEN];
        body[0] = 10; // AF_INET6
        body[7] = RTN_UNICAST;
        assert!(parse_route_message(&body).is_none());
    }

    /// The IPv6 prefix a router advertised is an on-link row with no gateway:
    /// the shape the neutral local-network discovery reads for the home prefix.
    #[test]
    fn a_connected_ipv6_prefix_parses_as_an_on_link_route() {
        let prefix: Ipv6Addr = "2001:db8:abcd:1::".parse().expect("v6 literal");
        let mut body = vec![0u8; RTMSG_LEN];
        body[0] = AF_INET6_U8;
        body[1] = 64;
        body[7] = RTN_UNICAST;
        push_attr(&mut body, RTA_DST, &prefix.octets());
        push_attr(&mut body, RTA_OIF, &3u32.to_ne_bytes());
        let route = parse_route_message(&body).expect("a unicast v6 row");
        assert_eq!(route.destination, IpAddr::V6(prefix));
        assert_eq!(route.prefix_length, 64);
        assert_eq!(route.next_hop, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(route.interface_index, 3);
    }

    /// A route with no output interface cannot be acted on.
    #[test]
    fn a_route_without_an_interface_is_skipped() {
        let mut body = vec![0u8; RTMSG_LEN];
        body[0] = AF_INET_U8;
        body[7] = RTN_UNICAST;
        push_attr(&mut body, RTA_DST, &[10, 0, 0, 0]);
        assert!(parse_route_message(&body).is_none());
    }

    fn rule_body(rule: &FibRule) -> Vec<u8> {
        encode_rule_mutation(RTM_NEWRULE, rule, 1)[NLMSG_HEADER_LEN..].to_vec()
    }

    /// `not fwmark 0xca6c lookup 51820` as a VPN installs it.
    fn vpn_rule_body(priority: u32) -> Vec<u8> {
        let mut body = vec![AF_INET_U8, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL];
        body.extend_from_slice(&FIB_RULE_INVERT.to_ne_bytes());
        push_attr(&mut body, FRA_PRIORITY, &priority.to_ne_bytes());
        push_attr(&mut body, 10, &0xca6cu32.to_ne_bytes()); // FRA_FWMARK
        push_attr(&mut body, FRA_TABLE, &51_820u32.to_ne_bytes());
        body
    }

    /// A moved rule keeps everything it matches on; only the priority changes.
    #[test]
    fn a_rule_moved_keeps_all_but_its_priority() {
        let body = vpn_rule_body(30_099);
        let moved = with_priority(&body, 32_765);
        let before = parse_raw_rule(&body).expect("parse");
        let after = parse_raw_rule(&moved).expect("parse");
        assert_eq!((before.priority, after.priority), (30_099, 32_765));
        assert_eq!(moved[..FIB_RULE_HDR_LEN], body[..FIB_RULE_HDR_LEN]);
        assert_eq!(with_priority(&moved, 30_099).len(), body.len());
        let parsed = parse_rule_message(&moved).expect("parse");
        assert_eq!(parsed.table, 51_820);
        assert!(parsed.narrowed, "the mark and the inversion survive");
    }

    #[test]
    fn a_raw_rule_knows_whether_it_is_ours() {
        assert!(!parse_raw_rule(&vpn_rule_body(30_099)).expect("parse").ours);
        assert!(
            parse_raw_rule(&rule_body(&uid_rule(None)))
                .expect("parse")
                .ours
        );
        let mut jump = vpn_rule_body(30_098);
        jump[7] = FR_ACT_GOTO;
        push_attr(&mut jump, FRA_GOTO, &32_000u32.to_ne_bytes());
        assert_eq!(
            parse_raw_rule(&jump).expect("parse").goto_target,
            Some(32_000)
        );
        assert_eq!(
            parse_raw_rule(&vpn_rule_body(30_098))
                .expect("parse")
                .goto_target,
            None
        );
    }

    fn uid_rule(suppress: Option<u8>) -> FibRule {
        FibRule {
            ipv6: false,
            priority: 30_100,
            table: 0x8000_03E8,
            uid_range: Some((1000, 1000)),
            suppress_prefixlen: suppress,
            iif_lo: true,
            narrowed: false,
            forwarded: false,
        }
    }

    /// Every field the kernel matches a rule by survives the wire, the wide
    /// table included.
    #[test]
    fn an_encoded_uid_rule_parses_back_to_the_same_rule() {
        for rule in [
            uid_rule(None),
            uid_rule(Some(2)),
            FibRule {
                ipv6: true,
                ..uid_rule(None)
            },
            FibRule {
                table: 254,
                ..uid_rule(Some(1))
            },
            FibRule {
                iif_lo: false,
                ..uid_rule(None)
            },
        ] {
            let msg = encode_rule_mutation(RTM_NEWRULE, &rule, 1);
            let declared = u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize;
            assert_eq!(declared, msg.len());
            assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), RTM_NEWRULE);
            let parsed = parse_rule_message(&msg[NLMSG_HEADER_LEN..]).expect("parse");
            assert_eq!(parsed, rule);
        }
    }

    /// The bytes a kernel reads: the header, then priority, table, suppression,
    /// the uid range and the `lo` ingress in that order, each a padded `rtattr`.
    #[test]
    fn a_uid_rule_has_the_layout_the_kernel_reads() {
        let msg = encode_rule_mutation(RTM_NEWRULE, &uid_rule(Some(2)), 7);
        let flags = u16::from_ne_bytes([msg[6], msg[7]]);
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
        assert_eq!(u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]), 7);
        let body = &msg[NLMSG_HEADER_LEN..];
        assert_eq!(&body[..8], &[AF_INET_U8, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL]);
        assert_eq!(&body[8..12], &[0, 0, 0, 0]);
        let range = [1000u32.to_ne_bytes(), 1000u32.to_ne_bytes()].concat();
        let mut want = Vec::new();
        for (kind, payload) in [
            (FRA_PRIORITY, 30_100u32.to_ne_bytes().to_vec()),
            (FRA_TABLE, 0x8000_03E8u32.to_ne_bytes().to_vec()),
            (FRA_SUPPRESS_PREFIXLEN, 2u32.to_ne_bytes().to_vec()),
            (FRA_UID_RANGE, range),
            (FRA_IIFNAME, b"lo\0".to_vec()),
        ] {
            want.extend_from_slice(&((RTATTR_HEADER_LEN + payload.len()) as u16).to_ne_bytes());
            want.extend_from_slice(&kind.to_ne_bytes());
            want.extend_from_slice(&payload);
            want.resize(align(want.len()), 0);
        }
        assert_eq!(&body[FIB_RULE_HDR_LEN..], want.as_slice());
    }

    /// `iif lo` is what keeps forwarded packets out of our tables; another
    /// ingress device is somebody else's selector.
    #[test]
    fn only_the_lo_ingress_reads_as_ours() {
        let mut body = rule_body(&FibRule {
            iif_lo: false,
            ..uid_rule(None)
        });
        push_attr(&mut body, FRA_IIFNAME, b"docker0\0");
        let parsed = parse_rule_message(&body).expect("parse");
        assert!(parsed.narrowed && !parsed.iif_lo);

        let parsed = parse_rule_message(&rule_body(&uid_rule(None))).expect("parse");
        assert!(parsed.iif_lo && !parsed.narrowed);
    }

    /// A delete asks for nothing to be created.
    #[test]
    fn a_rule_delete_carries_no_create_flags() {
        let msg = encode_rule_mutation(RTM_DELRULE, &uid_rule(None), 1);
        assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), RTM_DELRULE);
        assert_eq!(
            u16::from_ne_bytes([msg[6], msg[7]]),
            NLM_F_REQUEST | NLM_F_ACK
        );
    }

    /// The kernel dumps an unset suppression as -1; that is "none", not 255.
    #[test]
    fn an_unset_suppression_reads_as_none() {
        let mut body = rule_body(&uid_rule(None));
        push_attr(&mut body, FRA_SUPPRESS_PREFIXLEN, &u32::MAX.to_ne_bytes());
        assert_eq!(
            parse_rule_message(&body).expect("parse").suppress_prefixlen,
            None
        );
    }

    /// A rule that also matches a mark or an interface is not a uid selector,
    /// whatever its priority says.
    #[test]
    fn a_rule_with_another_selector_reads_as_narrowed() {
        let mut body = rule_body(&uid_rule(None));
        push_attr(&mut body, 10, &51820u32.to_ne_bytes()); // FRA_FWMARK
        assert!(parse_rule_message(&body).expect("parse").narrowed);

        let mut inverted = rule_body(&uid_rule(None));
        inverted[8..12].copy_from_slice(&FIB_RULE_INVERT.to_ne_bytes());
        assert!(parse_rule_message(&inverted).expect("parse").narrowed);
    }

    /// Rules of other actions (`unreachable`, `goto`) are not table lookups.
    #[test]
    fn a_rule_that_looks_up_nothing_is_skipped() {
        let mut body = rule_body(&uid_rule(None));
        body[7] = 7; // FR_ACT_UNREACHABLE
        assert!(parse_rule_message(&body).is_none());
    }

    /// A rule dump shares the walker with routes: every message of a datagram,
    /// up to `NLMSG_DONE`.
    #[test]
    fn a_rule_dump_datagram_yields_every_rule() {
        let mut datagram = encode_rule_mutation(RTM_NEWRULE, &uid_rule(None), 1);
        datagram.extend(encode_rule_mutation(RTM_NEWRULE, &uid_rule(Some(1)), 1));
        datagram.extend(frame(NLMSG_DONE, 0, 1, &[]));
        let mut rules = Vec::new();
        let (done, error) = walk_datagram(&datagram, |kind, body| {
            if kind == RTM_NEWRULE {
                rules.extend(parse_rule_message(body));
            }
        });
        assert!(done);
        assert_eq!(error, None);
        assert_eq!(rules, vec![uid_rule(None), uid_rule(Some(1))]);
        assert_eq!(
            encode_rule_dump(1).len(),
            NLMSG_HEADER_LEN + FIB_RULE_HDR_LEN
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_failure_carries_its_errno_instead_of_reading_as_retryable() {
        use nrr_platform_api::error::ErrorClass;

        // Any failing syscall sets errno; the point is what we WRAP it as.
        let _ = std::fs::File::open("/nrr-does-not-exist");
        let error = super::last_errno("open rtnetlink socket");

        match &error {
            nrr_platform_api::error::PlatformError::Errno { code, .. } => {
                assert_ne!(*code, 0, "the errno must survive the wrapping");
            }
            other => panic!("a netlink failure must not collapse into {other:?}"),
        }
        assert_ne!(
            error.classify(),
            ErrorClass::Retryable,
            "ENOENT is not something to retry forever"
        );
    }
}
