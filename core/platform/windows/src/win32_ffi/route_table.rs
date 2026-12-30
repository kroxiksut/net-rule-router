//! Forwarding-table FFI (`GetIpForwardTable2`, `CreateIpForwardEntry2`,
//! `DeleteIpForwardEntry2`), both address families.
//!
//! Backs the route-table operations on `WindowsApiPort`:
//! - `get_ip_forward_table` — enumerate all routes, IPv4 and IPv6
//! - `observe_unbound_route` — observe the current unconstrained route and source
//! - `create_ip_forward_entry` — add one route
//! - `delete_ip_forward_entry` — remove one route
//!
//! ## Memory ownership
//!
//! `GetIpForwardTable2` allocates a `MIB_IPFORWARD_TABLE2*` and the
//! caller must release it via `FreeMibTable`. We free it in the same
//! function before returning the owned `Vec<RouteEntry>` — callers
//! never see the raw pointer.
//!
//! ## `is_ours` flag
//!
//! `RouteEntry::is_ours` is a domain-level marker the storage layer
//! cross-references against persisted `(destination, prefix, ifIndex)`
//! tuples to determine which routes the apply layer added. This FFI
//! always reports `is_ours = false` — the caller stamps the field
//! after consulting `nrr-storage`.
//!
//! ## Route protocol
//!
//! Routes added via [`create_ip_forward_entry`] are marked with
//! `MIB_IPPROTO_NETMGMT` (numeric value `3`, also known as
//! `RouteProtocolNetMgmt`). This is the standard Windows convention
//! for routes added by user-mode network management code. It is
//! **not** a reliable cross-process identifier — multiple apps may
//! use the same protocol value — which is why `is_ours` is
//! storage-anchored, not protocol-anchored.

#![allow(unsafe_code)]

use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU32, NonZeroU64};

use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
    GetBestInterfaceEx, GetBestRoute2, GetIpForwardTable2, GetUnicastIpAddressEntry,
    InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    IpDadStatePreferred, AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
    SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
};

use nrr_platform_api::own_route_writes::{process_route_writes, OwnRouteWrites, RouteChangeKey};

use crate::error::PlatformError;
use crate::types::RouteEntry;
use crate::windows_api::WindowsUnboundRouteObservation;

const GET_OP: &str = "GetIpForwardTable2";
const CREATE_OP: &str = "CreateIpForwardEntry2";
const DELETE_OP: &str = "DeleteIpForwardEntry2";
const LUID_OP: &str = "ConvertInterfaceIndexToLuid";
const BEST_INTERFACE_OP: &str = "GetBestInterfaceEx";
const BEST_ROUTE_OP: &str = "GetBestRoute2";
const SOURCE_ADDRESS_OP: &str = "GetUnicastIpAddressEntry";

fn observe_consistent_route(
    mut query: impl FnMut() -> Result<WindowsUnboundRouteObservation, PlatformError>,
) -> Result<WindowsUnboundRouteObservation, PlatformError> {
    let first = query()?;
    if query()? != first {
        return Err(PlatformError::Transient {
            operation: BEST_ROUTE_OP,
            detail: "Windows changed the selected route or source during observation".into(),
        });
    }
    Ok(first)
}

/// Read the unconstrained route in this thread. Repeated agreement is a
/// stability check, not an atomic kernel snapshot or packet observation.
pub fn observe_unbound_route(
    destination: IpAddr,
) -> Result<WindowsUnboundRouteObservation, PlatformError> {
    if !is_unicast_address(destination)
        || matches!(destination, IpAddr::V6(ip) if ip.is_unicast_link_local())
    {
        return Err(PlatformError::NotSupported {
            reason: "unbound route observation requires an ordinary unicast destination",
        });
    }

    let address = inet_from_ip(destination);
    observe_consistent_route(|| sample_unbound_route(destination, &address))
}

fn is_unicast_address(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && match address {
            IpAddr::V4(ip) => !ip.is_broadcast(),
            IpAddr::V6(ip) => ip.to_ipv4_mapped().is_none(),
        }
}

fn sample_unbound_route(
    destination: IpAddr,
    address: &SOCKADDR_INET,
) -> Result<WindowsUnboundRouteObservation, PlatformError> {
    let mut index = 0;
    // SAFETY: SOCKADDR_INET stores a valid family-specific sockaddr at offset
    // zero. The address and writable output index live through the call.
    let status = unsafe { GetBestInterfaceEx(std::ptr::from_ref(address).cast(), &mut index) };
    if status != NO_ERROR.0 {
        return Err(PlatformError::Win32 {
            operation: BEST_INTERFACE_OP,
            code: status,
            message: format!("{BEST_INTERFACE_OP} returned 0x{status:08X}"),
        });
    }
    let interface_index = NonZeroU32::new(index).ok_or_else(|| PlatformError::Transient {
        operation: BEST_INTERFACE_OP,
        detail: "Windows reported an unspecified interface".into(),
    })?;
    let interface_luid = NonZeroU64::new(interface_luid_for_index(index)?).ok_or_else(|| {
        PlatformError::Transient {
            operation: BEST_INTERFACE_OP,
            detail: "Windows reported an unspecified interface LUID".into(),
        }
    })?;

    let luid = NET_LUID_LH {
        Value: interface_luid.get(),
    };
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: all pointers are valid for this synchronous call. The interface
    // has just been resolved and the destination has a family-specific address.
    let status = unsafe {
        GetBestRoute2(
            Some(std::ptr::from_ref(&luid)),
            interface_index.get(),
            None,
            address,
            0,
            &mut row,
            &mut source,
        )
    };
    if status != NO_ERROR {
        return Err(PlatformError::Win32 {
            operation: BEST_ROUTE_OP,
            code: status.0,
            message: format!("{BEST_ROUTE_OP} returned 0x{:08X}", status.0),
        });
    }
    let observed =
        decode_selected_route(destination, interface_index, interface_luid, &row, &source)?;

    let mut assigned = MIB_UNICASTIPADDRESS_ROW {
        Address: source,
        InterfaceLuid: luid,
        InterfaceIndex: interface_index.get(),
        ..Default::default()
    };
    // SAFETY: the initialized row contains a verified source family and
    // interface identity, and stays writable through the synchronous lookup.
    let status = unsafe { GetUnicastIpAddressEntry(&mut assigned) };
    if status != NO_ERROR {
        return Err(PlatformError::Win32 {
            operation: SOURCE_ADDRESS_OP,
            code: status.0,
            message: format!("{SOURCE_ADDRESS_OP} returned 0x{:08X}", status.0),
        });
    }
    verify_source_assignment(&assigned, &observed)?;
    Ok(observed)
}

fn decode_selected_route(
    destination: IpAddr,
    interface_index: NonZeroU32,
    interface_luid: NonZeroU64,
    row: &MIB_IPFORWARD_ROW2,
    source: &SOCKADDR_INET,
) -> Result<WindowsUnboundRouteObservation, PlatformError> {
    // SAFETY: `Value` is the integer view of all bits of `NET_LUID_LH`.
    let row_luid = unsafe { row.InterfaceLuid.Value };
    if row.InterfaceIndex != interface_index.get() || row_luid != interface_luid.get() {
        return Err(PlatformError::Transient {
            operation: BEST_ROUTE_OP,
            detail: "Windows returned a different route interface".into(),
        });
    }
    let route = decode_row(row)
        .filter(|route| prefix_covers(route, destination))
        .ok_or_else(|| PlatformError::Transient {
            operation: BEST_ROUTE_OP,
            detail: "Windows returned a route outside the destination prefix or family".into(),
        })?;
    let source = read_ip_from_inet(source)
        .filter(|source| source.is_ipv4() == destination.is_ipv4() && is_unicast_address(*source))
        .ok_or_else(|| PlatformError::Transient {
            operation: BEST_ROUTE_OP,
            detail: "Windows did not return a usable source in the destination family".into(),
        })?;
    let next_hop = (!route.next_hop.is_unspecified()).then_some(route.next_hop);
    if next_hop.is_some_and(|hop| !is_unicast_address(hop)) {
        return Err(PlatformError::Transient {
            operation: BEST_ROUTE_OP,
            detail: "Windows returned a next hop that is not unicast".into(),
        });
    }
    let next_hop_scope_id = if matches!(next_hop, Some(IpAddr::V6(_))) {
        // SAFETY: `decode_row` checked the IPv6 family in the union, and
        // `sin6_scope_id` is the integer view of the scope union.
        NonZeroU32::new(unsafe { row.NextHop.Ipv6.Anonymous.sin6_scope_id })
    } else {
        None
    };
    Ok(WindowsUnboundRouteObservation {
        destination,
        source,
        interface_index,
        interface_luid,
        route_prefix: (route.destination, route.prefix_length),
        next_hop,
        next_hop_scope_id,
        route_metric: route.metric,
    })
}

fn prefix_covers(route: &RouteEntry, destination: IpAddr) -> bool {
    let matching_bits = match (route.destination, destination) {
        (IpAddr::V4(prefix), IpAddr::V4(ip)) => (u32::from(prefix) ^ u32::from(ip)).leading_zeros(),
        (IpAddr::V6(prefix), IpAddr::V6(ip)) => {
            (u128::from(prefix) ^ u128::from(ip)).leading_zeros()
        }
        _ => return false,
    };
    matching_bits >= u32::from(route.prefix_length)
}

fn verify_source_assignment(
    assigned: &MIB_UNICASTIPADDRESS_ROW,
    observed: &WindowsUnboundRouteObservation,
) -> Result<(), PlatformError> {
    // SAFETY: `Value` is the integer view of all bits of `NET_LUID_LH`.
    let assigned_luid = unsafe { assigned.InterfaceLuid.Value };
    if assigned.InterfaceIndex != observed.interface_index.get()
        || assigned_luid != observed.interface_luid.get()
        || read_ip_from_inet(&assigned.Address) != Some(observed.source)
        || assigned.DadState != IpDadStatePreferred
        || assigned.ValidLifetime == 0
        || assigned.PreferredLifetime == 0
        || assigned.SkipAsSource.0 != 0
    {
        return Err(PlatformError::Transient {
            operation: SOURCE_ADDRESS_OP,
            detail: "Windows did not confirm a ready source on the selected interface".into(),
        });
    }
    Ok(())
}

/// Resolve a Windows `IfIndex` to its interface LUID (`NET_LUID.Value`).
///
/// The kill-switch pins a `FWPM_CONDITION_IP_LOCAL_INTERFACE` egress
/// condition, whose value is the 64-bit interface LUID — not the
/// `IfIndex`. `ConvertInterfaceIndexToLuid` is the documented mapping.
/// Returns `Err` on any non-`NO_ERROR` status (e.g. the index no longer
/// names a live interface); callers treat a failed resolution as
/// "no usable secondary LUID" and skip the kill-switch (fail-open).
pub fn interface_luid_for_index(ifindex: u32) -> Result<u64, PlatformError> {
    // Zero-initialised union; `ConvertInterfaceIndexToLuid` overwrites it.
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `ifindex` is a plain in-value; `&mut luid` is a valid
    // out-pointer living on this stack frame for the synchronous call.
    let status = unsafe { ConvertInterfaceIndexToLuid(ifindex, &mut luid) };
    if status != NO_ERROR {
        return Err(PlatformError::Win32 {
            operation: LUID_OP,
            code: status.0,
            message: format!(
                "ConvertInterfaceIndexToLuid({ifindex}) → 0x{:08X}",
                status.0
            ),
        });
    }
    // SAFETY: `NET_LUID_LH` is a union of a `u64 Value` and a bitfield
    // view of the same 64 bits; `Value` is always a valid read.
    Ok(unsafe { luid.Value })
}

/// `MIB_IPPROTO_NETMGMT` — standard "added by network management code"
/// protocol value. Defined in `iprtrmib.h` as `3`. The `windows-rs`
/// crate exposes it via [`windows::Win32::NetworkManagement::Ndis::
/// MIB_IPPROTO_NETMGMT`] but that constant uses a newtype wrapper; we
/// store the raw `i32` value used by `MIB_IPFORWARD_ROW2.Protocol`.
const PROTO_NET_MGMT_RAW: i32 = 3;

/// Enumerate all IPv4 forwarding-table entries.
///
/// Returns each route with `is_ours = false`. The caller is expected
/// to consult `nrr-storage` to mark its own routes.
pub fn enumerate_routes() -> Result<Vec<RouteEntry>, PlatformError> {
    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();

    // SAFETY: `GetIpForwardTable2` writes a freshly-allocated
    // `MIB_IPFORWARD_TABLE2*` into `table_ptr`. `AF_UNSPEC` (u16) is a
    // valid `ADDRESS_FAMILY` value and asks for BOTH families — asking for one
    // means never seeing the routes we install in the other, and a route we
    // cannot see is a route we can never take back. On error the pointer
    // remains null and we don't free it.
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table_ptr).0 };
    if code != NO_ERROR.0 {
        return Err(PlatformError::Win32 {
            operation: GET_OP,
            code,
            message: format!("Win32 error {code}"),
        });
    }
    if table_ptr.is_null() {
        // Defensive: success path with null table is undocumented but
        // produces no entries.
        return Ok(Vec::new());
    }

    // SAFETY: `table_ptr` was filled by Win32 and is non-null. We read
    // through it to walk the entries, then hand the pointer to
    // `FreeMibTable` (also Win32-owned) to release the allocation.
    let result = unsafe { read_table(table_ptr) };

    // SAFETY: `table_ptr` was allocated by Win32 via the matching
    // `GetIpForwardTable2`; this is the only correct way to release it.
    unsafe { FreeMibTable(table_ptr.cast()) };

    Ok(result)
}

/// Read the IPv6 address out of a `SOCKADDR_INET` union; `None` when the entry
/// is not IPv6.
fn read_ipv6_from_inet(addr: &SOCKADDR_INET) -> Option<std::net::Ipv6Addr> {
    // SAFETY: `si_family` is the union discriminator and is readable whichever
    // arm is set — both address arms start with the family field.
    let family = unsafe { addr.si_family };
    if family != AF_INET6 {
        return None;
    }
    // SAFETY: the family selects the `Ipv6: SOCKADDR_IN6` arm.
    let sa_in6 = unsafe { addr.Ipv6 };
    // SAFETY: `Byte` is a valid arm of the IN6_ADDR union; 16 network-order
    // bytes per the Win32 contract.
    let bytes = unsafe { sa_in6.sin6_addr.u.Byte };
    Some(std::net::Ipv6Addr::from(bytes))
}

/// Read every `MIB_IPFORWARD_ROW2` from a Win32-allocated table.
///
/// # Safety
///
/// `table` must be a valid, non-null pointer returned by
/// `GetIpForwardTable2` and not yet freed.
unsafe fn read_table(table: *const MIB_IPFORWARD_TABLE2) -> Vec<RouteEntry> {
    // SAFETY: `table` is a valid Win32 allocation per caller invariant.
    let header = unsafe { &*table };
    let count = header.NumEntries as usize;
    if count == 0 {
        return Vec::new();
    }
    // The `Table` field is declared as `[MIB_IPFORWARD_ROW2; 1]` (a
    // C VLA stand-in). The real allocation has `NumEntries` rows in
    // contiguous memory starting at `&header.Table[0]`.
    let first = header.Table.as_ptr();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: Win32 guarantees `count` consecutive valid rows after
        // `first`. Index arithmetic stays within the Win32 allocation.
        let row_ptr = unsafe { first.add(i) };
        // SAFETY: same — each row is a valid `MIB_IPFORWARD_ROW2`.
        let row = unsafe { &*row_ptr };
        if let Some(entry) = decode_row(row) {
            out.push(entry);
        }
    }
    out
}

/// Decode one `MIB_IPFORWARD_ROW2` into a [`RouteEntry`] of either family.
/// `None` when the row names a family we cannot read, or when destination and
/// next hop disagree — the kernel does not produce such a row, so it would mean
/// we misread the union.
fn decode_row(row: &MIB_IPFORWARD_ROW2) -> Option<RouteEntry> {
    let dest = read_ip_from_inet(&row.DestinationPrefix.Prefix)?;
    let next_hop = read_ip_from_inet(&row.NextHop)?;
    if std::mem::discriminant(&dest) != std::mem::discriminant(&next_hop) {
        return None;
    }
    Some(RouteEntry {
        destination: dest,
        prefix_length: row.DestinationPrefix.PrefixLength,
        next_hop,
        interface_index: row.InterfaceIndex,
        metric: row.Metric,
        is_ours: false,
        table: nrr_platform_api::RouteTableRef::Main,
    })
}

/// The address in a `SOCKADDR_INET` union, either family; `None` for any other.
fn read_ip_from_inet(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    read_ipv4_from_inet(addr)
        .map(IpAddr::V4)
        .or_else(|| read_ipv6_from_inet(addr).map(IpAddr::V6))
}

fn read_ipv4_from_inet(addr: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    // SAFETY: `si_family` is the discriminator arm of the union and
    // can always be read regardless of the variant currently set —
    // both `SOCKADDR_IN` and `SOCKADDR_IN6` start with the
    // `sin_family` / `sin6_family` field at the same offset.
    let family = unsafe { addr.si_family };
    if family != AF_INET {
        return None;
    }
    // SAFETY: `family == AF_INET` selects the `Ipv4: SOCKADDR_IN`
    // arm; reading `Ipv4` is sound when the family matches.
    let sa_in: SOCKADDR_IN = unsafe { addr.Ipv4 };
    // SAFETY: `S_addr` is a valid arm of the IN_ADDR union; bytes are
    // network-order per the Win32 contract.
    let net_order = unsafe { sa_in.sin_addr.S_un.S_addr };
    Some(Ipv4Addr::from(u32::from_be(net_order)))
}

/// Add a route. The new entry is tagged with `MIB_IPPROTO_NETMGMT`
/// (see module doc) and `Origin = NlroManual` (numeric 0) — typical
/// for routes installed by user-mode management code.
pub fn add_route(entry: &RouteEntry) -> Result<(), PlatformError> {
    let row = build_row(entry, /* with_protocol */ true);
    process_route_writes().noted(RouteChangeKey::of(entry, false), || {
        // SAFETY: `row` is a `repr(C)` `MIB_IPFORWARD_ROW2` populated with
        // valid IPv4 SOCKADDR_INET fields and a non-zero `InterfaceIndex`.
        // Win32 reads it but never retains the pointer past the call.
        let code = unsafe { CreateIpForwardEntry2(&row).0 };
        if code == NO_ERROR.0 {
            return Ok(());
        }
        Err(PlatformError::Win32 {
            operation: CREATE_OP,
            code,
            message: format!("Win32 error {code}"),
        })
    })
}

/// Whether a route notice of `row` is the echo of a change this process noted;
/// the echo is consumed.
pub(crate) fn is_own_echo(
    row: &MIB_IPFORWARD_ROW2,
    removed: bool,
    writes: &OwnRouteWrites,
    now: std::time::Instant,
) -> bool {
    decode_row(row).is_some_and(|entry| writes.take_echo(RouteChangeKey::of(&entry, removed), now))
}

/// Delete a route. Win32 matches the row by destination prefix and
/// interface — `Metric` and `NextHop` are also keyed in
/// `DeleteIpForwardEntry2`, so we fill them too.
pub fn delete_route(entry: &RouteEntry) -> Result<(), PlatformError> {
    let row = build_row(entry, /* with_protocol */ false);
    process_route_writes().noted(RouteChangeKey::of(entry, true), || {
        // SAFETY: same as [`add_route`].
        let code = unsafe { DeleteIpForwardEntry2(&row).0 };
        if code == NO_ERROR.0 {
            return Ok(());
        }
        Err(PlatformError::Win32 {
            operation: DELETE_OP,
            code,
            message: format!("Win32 error {code}"),
        })
    })
}

/// Build a zeroed `MIB_IPFORWARD_ROW2` with the relevant fields set
/// from a `RouteEntry`. `with_protocol = true` stamps the row with
/// `MIB_IPPROTO_NETMGMT` for [`add_route`]; delete leaves
/// `Protocol = 0` because Win32 keys the lookup on
/// `(DestinationPrefix, InterfaceIndex, NextHop)` only.
fn build_row(entry: &RouteEntry, with_protocol: bool) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: `MIB_IPFORWARD_ROW2` is `repr(C)`; the all-zero pattern is a
    // valid bit pattern to construct the struct before we initialise it.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { MaybeUninit::zeroed().assume_init() };

    // On the ADD path, stamp the documented default field values BEFORE
    // overriding the ones we care about. This is MANDATORY, not cosmetic: a
    // zeroed row leaves `ValidLifetime` and `PreferredLifetime` at 0, which
    // Windows treats as a zero-lifetime (deprecated) route. Such a route shows
    // as `Alive` in `Get-NetRoute` but is DEPRIORITISED in route selection — it
    // loses even to a SHORTER-prefix route on another interface. That was the
    // root cause of the mode-A `/2` counter-overlay losing to a VPN's
    // `0.0.0.0/1` + `128.0.0.0/1` redirect (so all non-rule traffic stayed on
    // the tunnel). `InitializeIpForwardEntry` sets infinite lifetimes and the
    // other defaults `route.exe` relies on — a manual `route add` of the same
    // `/2` wins, ours did not, purely because we skipped this call. The delete
    // path keys only on (DestinationPrefix, InterfaceIndex, NextHop), so it
    // needs no defaults and stays zeroed (preserving its no-protocol-stamp
    // contract).
    if with_protocol {
        // SAFETY: `row` is a valid, owned `MIB_IPFORWARD_ROW2`; the call only
        // writes default values into it.
        unsafe { InitializeIpForwardEntry(&mut row) };
    }

    // Destination prefix — wrap the address into the SOCKADDR_INET arm its
    // family selects. Both fields take the same family: `RouteEntry::family`
    // has already rejected a mismatched pair upstream.
    row.DestinationPrefix.Prefix = inet_from_ip(entry.destination);
    row.DestinationPrefix.PrefixLength = entry.prefix_length;

    row.NextHop = inet_from_ip(entry.next_hop);

    // Anonymous1 union has `InterfaceLuid: NET_LUID_LH | InterfaceIndex: u32`.
    // We fill `InterfaceIndex` only — Win32 looks up the LUID by index.
    // Setting LUID to zero is the documented "not specified" sentinel.
    // SAFETY: `NET_LUID_LH` is a union of `Value: u64` and a bitfield
    // struct; the all-zero pattern is the documented "not specified"
    // sentinel that defers to `InterfaceIndex` for lookup.
    row.InterfaceLuid = NET_LUID_LH { Value: 0 };
    row.InterfaceIndex = entry.interface_index;

    row.Metric = entry.metric;

    if with_protocol {
        // `Protocol` is `NL_ROUTE_PROTOCOL` newtype (i32). NetMgmt = 3.
        row.Protocol.0 = PROTO_NET_MGMT_RAW;
    }

    row
}

/// Build a `SOCKADDR_INET` whose IPv4 arm carries the given address.
fn inet_from_ip(addr: IpAddr) -> SOCKADDR_INET {
    match addr {
        IpAddr::V4(v4) => inet_from_ipv4(v4),
        IpAddr::V6(v6) => inet_from_ipv6(v6),
    }
}

/// Wrap an `Ipv6Addr` into the `Ipv6: SOCKADDR_IN6` arm of a `SOCKADDR_INET`.
///
/// `sin6_scope_id` stays zero: a scope only qualifies a link-local address, and
/// the interface a route leaves by is already named by `InterfaceIndex` — a
/// second, possibly disagreeing answer in the address itself is how a route
/// silently lands on the wrong link.
fn inet_from_ipv6(addr: Ipv6Addr) -> SOCKADDR_INET {
    let mut inet: SOCKADDR_INET =
        // SAFETY: zeroed SOCKADDR_INET is a documented "no-address"
        // sentinel; we immediately overwrite the V6 arm.
        unsafe { MaybeUninit::zeroed().assume_init() };
    inet.Ipv6 = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: addr.octets(),
            },
        },
        Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
    };
    inet
}

fn inet_from_ipv4(addr: Ipv4Addr) -> SOCKADDR_INET {
    let mut inet: SOCKADDR_INET =
        // SAFETY: zeroed SOCKADDR_INET is a documented "no-address"
        // sentinel; we immediately overwrite the V4 arm.
        unsafe { MaybeUninit::zeroed().assume_init() };
    inet.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from(addr).to_be(),
            },
        },
        sin_zero: [0; 8],
    };
    inet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_api::ProductionWindowsApi;
    use nrr_platform_api::route_table::RouteTablePort;
    use windows::Win32::Foundation::BOOLEAN;
    use windows::Win32::Networking::WinSock::IpDadStateTentative;

    #[test]
    fn windows_route_observation_rejects_changes_between_reads() {
        let expected = WindowsUnboundRouteObservation {
            destination: "2001:db8:14::55".parse().expect("destination"),
            source: "2001:db8:14::3".parse().expect("source"),
            interface_index: NonZeroU32::new(23).expect("interface index"),
            interface_luid: NonZeroU64::new(81).expect("interface LUID"),
            route_prefix: ("2001:db8:14::".parse().expect("prefix"), 64),
            next_hop: Some("fe80::1".parse().expect("gateway")),
            next_hop_scope_id: NonZeroU32::new(23),
            route_metric: 2,
        };
        assert_eq!(
            observe_consistent_route(|| Ok(expected)).expect("consistent route"),
            expected
        );
        for changed in [
            WindowsUnboundRouteObservation {
                interface_index: NonZeroU32::new(24).expect("different interface index"),
                ..expected
            },
            WindowsUnboundRouteObservation {
                interface_luid: NonZeroU64::new(82).expect("replacement adapter"),
                ..expected
            },
            WindowsUnboundRouteObservation {
                source: "2001:db8:14::4".parse().expect("different source"),
                ..expected
            },
            WindowsUnboundRouteObservation {
                route_prefix: (expected.route_prefix.0, 96),
                ..expected
            },
            WindowsUnboundRouteObservation {
                next_hop: Some("fe80::2".parse().expect("different gateway")),
                ..expected
            },
            WindowsUnboundRouteObservation {
                next_hop_scope_id: NonZeroU32::new(24),
                ..expected
            },
            WindowsUnboundRouteObservation {
                route_metric: 3,
                ..expected
            },
        ] {
            let mut snapshots = [Ok(expected), Ok(changed)].into_iter();
            assert!(observe_consistent_route(|| snapshots.next().expect("next sample")).is_err());
        }
    }

    #[test]
    fn windows_route_observation_checks_native_prefix_scope_and_source_readiness() {
        let destination = "2001:db8:14::55".parse().expect("destination");
        let subnet = "2001:db8:14::".parse().expect("subnet");
        let gateway = "fe80::1".parse().expect("link-local gateway");
        let source = "2001:db8:14::3".parse().expect("source");
        let index = NonZeroU32::new(23).expect("interface index");
        let luid = NonZeroU64::new(81).expect("interface LUID");
        let mut row = build_row(
            &RouteEntry {
                destination: subnet,
                prefix_length: 64,
                next_hop: gateway,
                interface_index: index.get(),
                metric: 2,
                is_ours: false,
                table: nrr_platform_api::RouteTableRef::Main,
            },
            true,
        );
        row.InterfaceLuid = NET_LUID_LH { Value: luid.get() };
        // SAFETY: the fixture gateway was initialized as IPv6.
        let mut scoped_gateway = unsafe { row.NextHop.Ipv6 };
        scoped_gateway.Anonymous = SOCKADDR_IN6_0 {
            sin6_scope_id: index.get(),
        };
        row.NextHop.Ipv6 = scoped_gateway;
        let source_address = inet_from_ip(source);
        let observed = decode_selected_route(destination, index, luid, &row, &source_address)
            .expect("matching native route");
        assert_eq!(observed.route_prefix, (subnet, 64));
        assert_eq!(observed.next_hop, Some(gateway));
        assert_eq!(observed.next_hop_scope_id, Some(index));
        assert_eq!(observed.route_metric, 2);

        let different_destination = "2001:db8:15::55".parse().expect("outside the prefix");
        assert!(
            decode_selected_route(different_destination, index, luid, &row, &source_address)
                .is_err()
        );
        let wrong_family = inet_from_ip(Ipv4Addr::LOCALHOST.into());
        assert!(decode_selected_route(destination, index, luid, &row, &wrong_family).is_err());

        let ready = MIB_UNICASTIPADDRESS_ROW {
            Address: source_address,
            InterfaceLuid: NET_LUID_LH { Value: luid.get() },
            InterfaceIndex: index.get(),
            DadState: IpDadStatePreferred,
            ValidLifetime: 10,
            PreferredLifetime: 5,
            ..Default::default()
        };
        verify_source_assignment(&ready, &observed).expect("source is ready");
        for stale in [
            MIB_UNICASTIPADDRESS_ROW {
                DadState: IpDadStateTentative,
                ..ready
            },
            MIB_UNICASTIPADDRESS_ROW {
                PreferredLifetime: 0,
                ..ready
            },
            MIB_UNICASTIPADDRESS_ROW {
                ValidLifetime: 0,
                ..ready
            },
            MIB_UNICASTIPADDRESS_ROW {
                SkipAsSource: BOOLEAN(1),
                ..ready
            },
            MIB_UNICASTIPADDRESS_ROW {
                InterfaceLuid: NET_LUID_LH { Value: 82 },
                ..ready
            },
            MIB_UNICASTIPADDRESS_ROW {
                InterfaceIndex: 24,
                ..ready
            },
            MIB_UNICASTIPADDRESS_ROW {
                Address: inet_from_ip(Ipv6Addr::LOCALHOST.into()),
                ..ready
            },
        ] {
            assert!(verify_source_assignment(&stale, &observed).is_err());
        }
    }

    #[test]
    fn the_live_unbound_route_selects_the_loopback_interface_for_both_families() {
        let api = ProductionWindowsApi;
        let addresses = api.unicast_ip_addresses().expect("observe local addresses");
        for destination in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let (_, expected_index) = addresses
                .iter()
                .find(|(address, _)| *address == destination)
                .expect("OS loopback address");
            let expected = api
                .interface_luid_for_index(*expected_index)
                .expect("loopback LUID");
            let observed = api
                .observe_unbound_route(destination)
                .expect("Windows must observe the live unconstrained loopback route");
            assert_eq!(observed.destination, destination);
            assert_eq!(
                observed.source, destination,
                "the OS-selected loopback source"
            );
            assert_eq!(observed.next_hop, None, "loopback has no gateway");
            assert_eq!(observed.interface_index.get(), *expected_index);
            assert_eq!(
                observed.interface_luid.get(),
                expected,
                "destination {destination}"
            );
        }
    }

    #[test]
    fn a_successful_unbound_lookup_cannot_confirm_a_windows_sid_or_dns_route() {
        let api = ProductionWindowsApi;
        let destination = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let principal =
            nrr_platform_api::enforcement::UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001")
                .expect("fixture SID");
        api.observe_unbound_route(destination)
            .expect("local unbound route");
        assert!(matches!(
            api.observe_principal_egress(destination, &principal),
            Err(PlatformError::NotSupported { .. })
        ));
    }

    #[test]
    #[ignore = "requires dual-stack Primary and Secondary lab listeners and routes"]
    fn the_live_unbound_route_matches_lab_tcp_connections() {
        use std::collections::HashSet;
        use std::net::{SocketAddr, TcpStream};
        use std::time::Duration;

        let fixtures = std::env::var("NRR_ROUTE_FIXTURE_ENDPOINTS")
            .expect("set the lab targets as semicolon-separated socket-address=ifindex pairs");
        let fixtures: Vec<(SocketAddr, u32)> = fixtures
            .split(';')
            .map(|pair| {
                let (endpoint, index) = pair.split_once('=').expect("socket-address=ifindex pair");
                (
                    endpoint.parse().expect("lab socket address"),
                    index.parse().expect("lab interface index"),
                )
            })
            .collect();
        assert_eq!(fixtures.len(), 4, "one target per family on each link");
        for ipv4 in [true, false] {
            let interfaces: HashSet<_> = fixtures
                .iter()
                .filter(|(endpoint, _)| endpoint.is_ipv4() == ipv4)
                .map(|(_, index)| *index)
                .collect();
            assert_eq!(interfaces.len(), 2, "distinct links for each family");
        }

        let api = ProductionWindowsApi;
        for (destination, expected_index) in fixtures {
            let expected_luid = api
                .interface_luid_for_index(expected_index)
                .expect("resolve the expected lab interface");
            let observed = api
                .observe_unbound_route(destination.ip())
                .expect("observe the unconstrained lab route");
            assert_eq!(
                observed.interface_index.get(),
                expected_index,
                "destination {destination}"
            );
            assert_eq!(
                observed.interface_luid.get(),
                expected_luid,
                "destination {destination}"
            );

            let stream = TcpStream::connect_timeout(&destination, Duration::from_secs(3))
                .expect("connect to the isolated lab listener");
            let source = stream.local_addr().expect("read the connected source");
            assert_eq!(observed.source, source.ip(), "destination {destination}");
            let interfaces: HashSet<_> = api
                .unicast_ip_addresses()
                .expect("read current local addresses")
                .into_iter()
                .filter_map(|(address, index)| (address == source.ip()).then_some(index))
                .collect();
            assert_eq!(
                interfaces,
                HashSet::from([expected_index]),
                "local endpoint {source} for destination {destination}"
            );
            println!(
                "route_fixture source={source} destination={destination} ifindex={expected_index}"
            );
        }
    }

    /// Smoke test: enumerate works on a real Windows host. The kernel
    /// always has at least one IPv4 route (loopback), so we expect
    /// non-empty output. Read-only — no admin rights required.
    #[test]
    fn enumerate_routes_returns_non_empty_on_windows() {
        let routes = enumerate_routes().expect("GetIpForwardTable2 must succeed");
        assert!(
            !routes.is_empty(),
            "kernel always carries at least one IPv4 route"
        );
        for r in &routes {
            assert!(!r.is_ours, "FFI never marks routes as ours");
        }
    }

    /// The notice of a route we added is our echo; the same route removed by
    /// someone else, or another route, is news.
    #[test]
    fn the_notice_of_our_own_write_is_recognised_by_its_row() {
        let ours = RouteEntry {
            destination: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            prefix_length: 32,
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
            interface_index: 12,
            metric: 5,
            is_ours: true,
            table: nrr_platform_api::RouteTableRef::Main,
        };
        let other = RouteEntry {
            destination: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
            ..ours.clone()
        };
        let writes = OwnRouteWrites::default();
        let now = std::time::Instant::now();
        writes.expect(RouteChangeKey::of(&ours, false), now);
        let row = build_row(&ours, true);
        assert!(!is_own_echo(&build_row(&other, true), false, &writes, now));
        assert!(
            !is_own_echo(&row, true, &writes, now),
            "a removal we did not make"
        );
        assert!(is_own_echo(&row, false, &writes, now));
    }

    /// Round-trip: build a row, decode it back, expect the same fields.
    /// Catches mistakes in `inet_from_ipv4` ↔ `read_ipv4_from_inet`.
    #[test]
    fn build_row_roundtrip_matches_decode() {
        let entry = RouteEntry {
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_length: 24,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            interface_index: 5,
            metric: 100,
            is_ours: true, // ignored by build_row
            table: nrr_platform_api::RouteTableRef::Main,
        };
        let row = build_row(&entry, true);
        let decoded = decode_row(&row).expect("IPv4 row must decode");
        assert_eq!(decoded.destination, entry.destination);
        assert_eq!(decoded.prefix_length, entry.prefix_length);
        assert_eq!(decoded.next_hop, entry.next_hop);
        assert_eq!(decoded.interface_index, entry.interface_index);
        assert_eq!(decoded.metric, entry.metric);
        // FFI always reports is_ours = false — caller stamps via storage.
        assert!(!decoded.is_ours);
        // Protocol stamped for add path.
        assert_eq!(row.Protocol.0, PROTO_NET_MGMT_RAW);
    }

    /// The v6 arm of `SOCKADDR_INET` is a different union member and a
    /// different width; a round trip is what proves we write and read the same
    /// one. Getting this wrong yields a syntactically valid address that is
    /// simply not the one asked for — a wrong answer, not a failure.
    #[test]
    fn build_row_roundtrip_matches_decode_for_v6() {
        let dest: Ipv6Addr = "2001:db8::1".parse().expect("v6");
        let gw: Ipv6Addr = "fe80::1".parse().expect("v6");
        let entry = RouteEntry {
            destination: IpAddr::V6(dest),
            prefix_length: 128,
            next_hop: IpAddr::V6(gw),
            interface_index: 7,
            metric: 42,
            is_ours: true,
            table: nrr_platform_api::RouteTableRef::Main,
        };
        let row = build_row(&entry, true);
        let decoded = decode_row(&row).expect("IPv6 row must decode");
        assert_eq!(decoded.destination, entry.destination);
        assert_eq!(decoded.prefix_length, 128);
        assert_eq!(decoded.next_hop, entry.next_hop);
        assert_eq!(decoded.interface_index, entry.interface_index);
    }

    /// An on-link v6 route — no gateway — is the only shape available out of a
    /// tunnel that carries no IPv6 address of its own, which is how IPv6 leaves
    /// most VPN interfaces. It must survive the round trip as v6, not decay
    /// into an unspecified v4 address.
    #[test]
    fn an_on_link_v6_route_keeps_its_family_through_the_row() {
        let dest: Ipv6Addr = "2001:db8::2".parse().expect("v6");
        let entry = RouteEntry {
            destination: IpAddr::V6(dest),
            prefix_length: 128,
            next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            interface_index: 9,
            metric: 1,
            is_ours: true,
            table: nrr_platform_api::RouteTableRef::Main,
        };
        let decoded = decode_row(&build_row(&entry, true)).expect("row must decode");
        assert_eq!(decoded.next_hop, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert!(decoded.next_hop.is_unspecified());
    }

    /// `family()` is what the lowering consults before touching the kernel.
    #[test]
    fn a_mixed_family_route_has_no_family() {
        let entry = RouteEntry {
            destination: IpAddr::V6("2001:db8::3".parse().expect("v6")),
            prefix_length: 128,
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            interface_index: 3,
            metric: 1,
            is_ours: true,
            table: nrr_platform_api::RouteTableRef::Main,
        };
        assert!(entry.family().is_none());
    }

    #[test]
    fn build_row_for_delete_omits_protocol_stamp() {
        let entry = RouteEntry {
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_length: 24,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            interface_index: 5,
            metric: 100,
            is_ours: true,
            table: nrr_platform_api::RouteTableRef::Main,
        };
        let row = build_row(&entry, false);
        assert_eq!(
            row.Protocol.0, 0,
            "delete path leaves Protocol unstamped — Win32 keys on prefix+ifindex"
        );
    }
}
