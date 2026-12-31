//! System DNS redirect port.
//!
//! Points the OS resolver at NetRuleRouter's loopback DNS listener so rule-host
//! queries transit our resolver (`EnforcementMode::Resolver`), and restores the
//! prior configuration cleanly on stop / crash. This is the genuinely
//! OS-specific half of Mode B — the listener and the rule-host policy are
//! neutral. Per the policy/mechanism seam it sits behind the
//! [`SystemDnsRedirectPort`] trait, with per-OS impls:
//!
//! - **Windows** — NRPT (Name Resolution Policy Table). NRPT routes a namespace
//!   (here `.`, i.e. all names) to our loopback resolver without touching
//!   per-adapter DNS, and is cleanly reversible — preferred over rewriting
//!   adapter DNS servers. The rule is written straight into the registry inside
//!   one transaction ([`NrptRuleStore`]): the DNS client re-reads the table on
//!   every change and rejects a half-written rule — with the whole table — so
//!   the seven values must land at once. Only the read of the table *in force*
//!   still goes through PowerShell ([`CommandRunner`]); it has no registry form.
//! - **Linux / macOS** — systemd-resolved / `resolv.conf`, `scutil` (future).
//!
//! Both mechanisms sit behind traits with fakes, so the redirect / restore /
//! verify logic keeps its tests on any host; only the thin Windows-gated
//! [`PowerShellRunner`] and [`TransactedNrptStore`] touch the OS.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use nrr_platform_api::adapters::names_indicate_virtual_machine_network;
use nrr_platform_api::dns::{
    once_per_link, once_per_server, DnsCacheControlPort, UpstreamDnsCandidate,
};
// The flush is a real API call on Windows; other hosts, where only the
// fake-backed tests of this module run, get the no-op.
#[cfg(not(target_os = "windows"))]
use nrr_platform_api::dns::NoopDnsCacheControl as DefaultDnsCacheControl;
use nrr_platform_api::fake_ip::FakeIpPoolConfig;

#[cfg(target_os = "windows")]
use crate::dns::WindowsDnsCacheControl as DefaultDnsCacheControl;
use crate::error::PlatformError;

/// Comment stamped on OUR NRPT rule so `restore` / `verify` only ever touch the
/// rule this service created, never a VPN client's or an admin's own rule.
const NRPT_MARKER: &str = "NetRuleRouter-ModeB-DnsRedirect";

/// Marker on the rules that step OUT of a namespace. A separate marker on
/// purpose: the catch-all's own sweep removes every rule carrying its marker
/// under a different key, and these are supposed to sit beside it.
const NRPT_EXEMPT_MARKER: &str = "NetRuleRouter-DnsScopeExemption";

/// Marker on the rules that keep a rule host with our listener inside a
/// namespace left to another resolver. Its own marker for the same reason.
const NRPT_KEEP_MARKER: &str = "NetRuleRouter-RuleNameKeep";

// The neutral system-DNS-redirect PORT + its handle/state types live
// in `nrr-platform-api`; re-export so `nrr_platform_windows::dns_redirect::*`
// paths keep resolving unchanged. The Windows NRPT MECHANISM below impls it via
// the internal `CommandRunner` (PowerShell) abstraction, which stays here.
pub use nrr_platform_api::dns_redirect::{
    DnsNamespaceExemption, RedirectHandle, RedirectState, SystemDnsRedirectPort,
};

mod search_list;
#[cfg(target_os = "windows")]
pub use search_list::WindowsSearchList;
pub use search_list::{
    release_search_list, sync_search_list, SearchListOutcome, SearchListStore, SearchListView,
};

/// Output of a shell command: whether it succeeded plus its captured streams.
#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a PowerShell script and returns its outcome. Abstracted so the NRPT
/// redirect logic is unit-testable without a live Windows DNS client.
pub trait CommandRunner: Send + Sync {
    fn run_powershell(&self, script: &str) -> Result<CommandOutput, PlatformError>;
}

/// Registry key of OUR rule under `DnsPolicyConfig`. Fixed for the product's
/// lifetime, like the marker: the rule is created and replaced in place, and
/// the sweep can name it without a scan.
const NRPT_RULE_KEY: &str = "{5E0C2A17-8B3D-4F61-9C4A-2D7E6F1B0A93}";

/// `ConfigOptions` bit: the rule carries generic DNS servers.
const NRPT_CONFIG_GENERIC_DNS_SERVERS: u32 = 0x8;

/// Rule schema the Windows 8+ DNS client reads.
const NRPT_RULE_VERSION: u32 = 2;

/// The three storage kinds the DNS client's rule schema uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryValueKind {
    Sz,
    MultiSz,
    Dword,
}

/// One registry value of an NRPT rule, bytes exactly as the DNS client reads
/// them (UTF-16LE with the terminators the kind demands; little-endian DWORD).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryValue {
    pub name: &'static str,
    pub kind: RegistryValueKind,
    pub data: Vec<u8>,
}

fn utf16_bytes(text: &str, terminators: usize) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::repeat_n(0, terminators))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn sz(name: &'static str, text: &str) -> RegistryValue {
    RegistryValue {
        name,
        kind: RegistryValueKind::Sz,
        data: utf16_bytes(text, 1),
    }
}

/// A one-entry `REG_MULTI_SZ`: the entry's terminator plus the list's.
fn multi_sz(name: &'static str, text: &str) -> RegistryValue {
    RegistryValue {
        name,
        kind: RegistryValueKind::MultiSz,
        data: utf16_bytes(text, 2),
    }
}

/// A `REG_MULTI_SZ` of several strings: each NUL-terminated, the list too.
fn multi_sz_list(name: &'static str, texts: &[String]) -> RegistryValue {
    let mut data: Vec<u8> = texts.iter().flat_map(|text| utf16_bytes(text, 1)).collect();
    data.extend(0u16.to_le_bytes());
    RegistryValue {
        name,
        kind: RegistryValueKind::MultiSz,
        data,
    }
}

fn dword(name: &'static str, value: u32) -> RegistryValue {
    RegistryValue {
        name,
        kind: RegistryValueKind::Dword,
        data: value.to_le_bytes().to_vec(),
    }
}

/// The seven values of a catch-all rule sending every name (`.`) to
/// `listener_ip` — the exact set `Add-DnsClientNrptRule` writes. Any subset
/// is a rule the DNS client rejects, and it rejects the whole table with it.
pub fn nrpt_rule_values(listener_ip: &str, marker: &str) -> Vec<RegistryValue> {
    vec![
        sz("Comment", marker),
        sz("DisplayName", ""),
        sz("IPSECCARestriction", ""),
        multi_sz("Name", "."),
        sz("GenericDNSServers", listener_ip),
        dword("ConfigOptions", NRPT_CONFIG_GENERIC_DNS_SERVERS),
        dword("Version", NRPT_RULE_VERSION),
    ]
}

/// The seven values of a rule that sends ONE namespace to the servers that
/// own it. Same shape as the catch-all — the DNS client rejects any subset —
/// differing only in the namespace and in carrying several servers.
///
/// The namespace is written with a leading dot: that is how the table spells
/// "this name and everything under it", and it is what makes this rule beat
/// the catch-all for the names it covers.
pub fn nrpt_namespace_rule_values(suffix: &str, servers: &str) -> Vec<RegistryValue> {
    vec![
        sz("Comment", NRPT_EXEMPT_MARKER),
        sz("DisplayName", ""),
        sz("IPSECCARestriction", ""),
        multi_sz("Name", &format!(".{suffix}")),
        sz("GenericDNSServers", servers),
        dword("ConfigOptions", NRPT_CONFIG_GENERIC_DNS_SERVERS),
        dword("Version", NRPT_RULE_VERSION),
    ]
}

/// The rule that keeps one rule host with our listener: the name itself and
/// everything under it, so a rule widened to subdomains keeps those too. The
/// DNS client prefers the longest matching namespace, so this outranks the
/// exemption it sits inside.
pub fn nrpt_keep_rule_values(name: &str, listener_ip: &str) -> Vec<RegistryValue> {
    vec![
        sz("Comment", NRPT_KEEP_MARKER),
        sz("DisplayName", ""),
        sz("IPSECCARestriction", ""),
        multi_sz_list("Name", &[name.to_string(), format!(".{name}")]),
        sz("GenericDNSServers", listener_ip),
        dword("ConfigOptions", NRPT_CONFIG_GENERIC_DNS_SERVERS),
        dword("Version", NRPT_RULE_VERSION),
    ]
}

/// Registry key for one kept name, stable per name like the exemption keys.
pub fn nrpt_keep_key(name: &str) -> String {
    format!("{{NRR-KEEP-{:016X}}}", fnv1a(name))
}

/// Registry key for one namespace exemption.
///
/// Derived from the namespace so the same claim always lands on the same key:
/// a reconnecting VPN then replaces its own rule instead of accumulating one
/// per session. Hex of a stable hash, because a key name may not carry the
/// characters a domain can.
pub fn nrpt_exemption_key(suffix: &str) -> String {
    format!("{{NRR-EXEMPT-{:016X}}}", fnv1a(suffix))
}

/// FNV-1a: no dependency, and the only property needed is that the same
/// string maps to the same key.
fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// What a scan of the rule table found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NrptTableScan {
    /// Our rule is under its key with every expected value, byte for byte.
    pub ours_intact: bool,
    /// Rules without a `Version` — left by a writer that died mid-rule. The DNS
    /// client rejects the whole table over one of these.
    pub damaged: usize,
    /// Another writer's complete rule sends every name (`.`) elsewhere. It
    /// competes with ours for the same namespace.
    pub foreign_catch_all: bool,
}

/// The rule table itself — the registry on Windows, a map in tests.
///
/// A write is atomic: the DNS client re-reads the table on every change and a
/// rule must appear whole or not at all.
pub trait NrptRuleStore: Send + Sync {
    /// Create or replace the rule under `key` with exactly `values`.
    fn write_rule(&self, key: &str, values: &[RegistryValue]) -> Result<(), PlatformError>;
    /// Delete the rule under `key`; `Ok(false)` when there was none.
    fn delete_rule(&self, key: &str) -> Result<bool, PlatformError>;
    /// Check our rule under `key` against `expected` and count damaged rules.
    fn scan(&self, key: &str, expected: &[RegistryValue]) -> Result<NrptTableScan, PlatformError>;
    /// Delete what [`sweep_takes`] says must not be there: our rules left
    /// without a `Version`, and every rule carrying `marker` under a key other
    /// than `keep` (copies from before the key was fixed). Returns how many went.
    fn sweep_orphans(&self, marker: &str, keep: &str) -> Result<usize, PlatformError>;
}

/// Every marker our rules carry.
#[cfg(any(target_os = "windows", test))]
const OUR_MARKERS: [&str; 3] = [NRPT_MARKER, NRPT_EXEMPT_MARKER, NRPT_KEEP_MARKER];

/// Whether a sweep deletes the rule under `key`: a stale copy of `marker`'s
/// rule under any key but `keep`, or a rule of ours left without a `Version`.
/// Another writer's rule without one is left alone: it may be mid-write, and
/// deleting it breaks that program's names.
#[cfg(any(target_os = "windows", test))]
fn sweep_takes(key: &str, has_version: bool, our_marker: bool, carries: bool, keep: &str) -> bool {
    let our_key = key.eq_ignore_ascii_case(NRPT_RULE_KEY)
        || key
            .get(..5)
            .is_some_and(|head| head.eq_ignore_ascii_case("{NRR-"));
    let half_written_ours = !has_version && (our_key || our_marker);
    half_written_ours || (carries && !key.eq_ignore_ascii_case(keep))
}

/// PowerShell listing candidate upstream IPv4 DNS servers as tab-separated
/// `<ifIndex> <server> <adapter description> <adapter name>` lines. Emits the
/// DNS server(s) of the interface that owns the DEFAULT ROUTE (the active
/// egress, lowest route metric) FIRST, then the servers of every CONNECTED
/// interface as a fallback. The interface column lets the caller prefer the link
/// its routing policy uses.
///
/// It rejects nothing on its own: WHICH of these is a resolver we may forward to
/// is a policy question, and it is decided in Rust by [`is_usable_upstream`],
/// against the same adapter classifier the kill-switch and the traffic counter
/// use. The two name columns exist for exactly that — a filter spelled here
/// would be a second, invisible definition of "adapter we ignore".
///
/// Both halves are gated on `ConnectionState -eq 'Connected'`: a disconnected
/// adapter — an unplugged NIC, an idle Wi-Fi radio, a Bluetooth PAN — keeps its
/// statically configured DNS server, and that entry is indistinguishable from a
/// live one in the raw list. Taking it forwards every query into a black hole,
/// which is exactly what happens at boot: the service arms before any default
/// route exists, so only the fallback half runs.
///
/// The fallback is ordered by interface metric rather than by interface index,
/// because index order is arbitrary with respect to which link the machine
/// actually uses. Neither ordering is a liveness claim — the caller probes —
/// but a better first guess saves a probe timeout on every boot.
///
/// If the interface query itself yields nothing (it is the newest of these
/// cmdlets, and the DNS list is the older, more universally available one), the
/// gate opens rather than starving the caller of candidates: an unprobed list
/// beats no list, since the probe is what actually decides.
fn upstream_dns_script() -> &'static str {
    "$ErrorActionPreference='SilentlyContinue'; \
     $live = @(Get-NetIPInterface -AddressFamily IPv4 | \
       Where-Object { $_.ConnectionState -eq 'Connected' } | \
       Sort-Object -Property InterfaceMetric | \
       Select-Object -ExpandProperty ifIndex); \
     if ($live.Count -eq 0) { \
       $live = @(Get-DnsClientServerAddress -AddressFamily IPv4 | \
         Select-Object -ExpandProperty InterfaceIndex) \
     }; \
     $idx = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | \
       Sort-Object -Property RouteMetric | \
       Select-Object -First 1 -ExpandProperty ifIndex; \
     $order = @(); \
     if ($idx -and ($live -contains $idx)) { $order += $idx }; \
     $order += $live; \
     foreach ($i in $order) { \
       $a = Get-NetAdapter -InterfaceIndex $i -IncludeHidden | Select-Object -First 1; \
       Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 | \
       Select-Object -ExpandProperty ServerAddresses | \
       Where-Object { $_ } | \
       ForEach-Object { \"$i`t$_`t$($a.InterfaceDescription)`t$($a.Name)\" } \
     }"
}

/// Every routable upstream candidate the script emits, best first, deduplicated
/// by server address.
///
/// The caller probes these in order and rotates on failure, so the list matters
/// more than its head: an adapter can be connected and still have an
/// unreachable resolver (captive portal, VPN mid-handshake).
pub fn capture_upstream_dns_candidates_v4<R: CommandRunner>(
    runner: &R,
) -> Vec<UpstreamDnsCandidate> {
    once_per_server(upstream_dns_lines_v4(runner), |c| c.server)
}

/// The same, each server listed once per interface that offers it: a server a
/// foreign tunnel and our own adapter both list must survive barring the
/// tunnel's interface.
pub fn capture_upstream_dns_candidates_v4_per_link<R: CommandRunner>(
    runner: &R,
) -> Vec<UpstreamDnsCandidate> {
    once_per_link(upstream_dns_lines_v4(runner))
}

/// Every usable `(interface, server)` line the script emits, repeats included.
fn upstream_dns_lines_v4<R: CommandRunner>(runner: &R) -> Vec<UpstreamDnsCandidate> {
    let Ok(out) = runner.run_powershell(upstream_dns_script()) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    out.stdout
        .lines()
        .filter_map(parse_candidate_line)
        .filter(is_usable_upstream)
        .map(|parsed| UpstreamDnsCandidate::new(parsed.index, parsed.server))
        .collect()
}

/// One emitted candidate line, split into its columns.
struct CandidateLine<'a> {
    index: Option<u32>,
    server: Ipv4Addr,
    description: &'a str,
    friendly_name: &'a str,
}

/// `"17\t192.168.0.1\tPCI Ethernet\tEthernet"` → columns. A bare address, or
/// the older space-separated `<index> <addr>` shape, still parses (with no
/// names), so a degraded emitter never silently yields nothing.
fn parse_candidate_line(line: &str) -> Option<CandidateLine<'_>> {
    let mut columns = line.trim_end().split('\t');
    let head = columns.next()?.trim();
    let (index, addr) = match columns.next() {
        Some(addr) => (head.parse::<u32>().ok(), addr.trim()),
        None => match head.split_once(char::is_whitespace) {
            Some((idx, rest)) => (idx.trim().parse::<u32>().ok(), rest.trim()),
            None => (None, head),
        },
    };
    Some(CandidateLine {
        index,
        server: addr.parse::<Ipv4Addr>().ok()?,
        description: columns.next().unwrap_or_default().trim(),
        friendly_name: columns.next().unwrap_or_default().trim(),
    })
}

/// Whether this line names a resolver we may actually forward to.
///
/// Three ways it is not. The address is not routable. The address comes out of
/// our own fake-IP pool — our TUN carries the lowest interface metric on the
/// box, so it heads this very list, and forwarding there points the resolver at
/// itself. Or the adapter is a hypervisor's host-only / NAT network, whose DNS
/// answers its guests and black-holes everything else: a NAT adapter that has
/// been given a resolver looks exactly like a live link here, and every query
/// then burns a probe timeout.
///
/// Names we could not read leave the gate open — an unprobed candidate beats no
/// candidate, and the caller probes. Dropping the last real upstream would cost
/// general name resolution, which is the worse failure by far.
fn is_usable_upstream(line: &CandidateLine<'_>) -> bool {
    let server = line.server;
    if server.is_loopback() || server.is_unspecified() || server.is_broadcast() {
        return false;
    }
    if FakeIpPoolConfig::is_default_pool_addr(IpAddr::V4(server)) {
        return false;
    }
    !names_indicate_virtual_machine_network(line.description, line.friendly_name)
}

/// The preferred upstream — the head of [`capture_upstream_dns_candidates_v4`].
/// `None` when none can be determined; the caller MUST then NOT redirect, or
/// general (non-rule) DNS would break. Generic over [`CommandRunner`] so it is
/// unit-testable.
pub fn capture_upstream_dns_v4<R: CommandRunner>(runner: &R) -> Option<Ipv4Addr> {
    capture_upstream_dns_candidates_v4(runner)
        .into_iter()
        .next()
        .map(|c| c.server)
}

/// Windows implementation of [`SystemDnsServersPort`] over the live PowerShell
/// runner. Gated with the runner it drives — the enumeration logic above stays
/// portable so it keeps its tests on any host.
#[cfg(target_os = "windows")]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsSystemDnsServers;

#[cfg(target_os = "windows")]
impl nrr_platform_api::dns::SystemDnsServersPort for WindowsSystemDnsServers {
    fn upstream_candidates_v4(&self) -> Vec<UpstreamDnsCandidate> {
        capture_upstream_dns_candidates_v4(&PowerShellRunner)
    }

    fn upstream_candidates_v6(&self) -> Vec<nrr_platform_api::dns::UpstreamDnsServer> {
        capture_upstream_dns_candidates_v6(&PowerShellRunner)
    }

    fn upstream_candidates_v4_per_link(&self) -> Vec<UpstreamDnsCandidate> {
        capture_upstream_dns_candidates_v4_per_link(&PowerShellRunner)
    }

    fn upstream_candidates_v6_per_link(&self) -> Vec<nrr_platform_api::dns::UpstreamDnsServer> {
        capture_upstream_dns_candidates_v6_per_link(&PowerShellRunner)
    }
}

/// The IPv6 twin of [`upstream_dns_script`]: the connected v6 interfaces by
/// metric, default-route interface first, each with its v6 servers.
fn upstream_dns_script_v6() -> &'static str {
    "$ErrorActionPreference='SilentlyContinue'; \
     $live = @(Get-NetIPInterface -AddressFamily IPv6 | \
       Where-Object { $_.ConnectionState -eq 'Connected' } | \
       Sort-Object -Property InterfaceMetric | \
       Select-Object -ExpandProperty ifIndex); \
     $idx = Get-NetRoute -DestinationPrefix '::/0' | \
       Sort-Object -Property RouteMetric | \
       Select-Object -First 1 -ExpandProperty ifIndex; \
     $order = @(); \
     if ($idx -and ($live -contains $idx)) { $order += $idx }; \
     $order += $live; \
     foreach ($i in $order) { \
       $a = Get-NetAdapter -InterfaceIndex $i -IncludeHidden | Select-Object -First 1; \
       Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv6 | \
       Select-Object -ExpandProperty ServerAddresses | \
       Where-Object { $_ } | \
       ForEach-Object { \"$i`t$_`t$($a.InterfaceDescription)`t$($a.Name)\" } \
     }"
}

/// Every routable IPv6 upstream the v6 script emits, best first, deduplicated.
/// Link-local servers are left out: the address alone does not say which
/// link, and a wrong guess is a probe timeout on every re-selection.
pub fn capture_upstream_dns_candidates_v6<R: CommandRunner>(
    runner: &R,
) -> Vec<nrr_platform_api::dns::UpstreamDnsServer> {
    once_per_server(upstream_dns_lines_v6(runner), |c| c.server)
}

/// The IPv6 twin of [`capture_upstream_dns_candidates_v4_per_link`].
pub fn capture_upstream_dns_candidates_v6_per_link<R: CommandRunner>(
    runner: &R,
) -> Vec<nrr_platform_api::dns::UpstreamDnsServer> {
    once_per_link(upstream_dns_lines_v6(runner))
}

/// Every usable IPv6 `(interface, server)` line, repeats included.
fn upstream_dns_lines_v6<R: CommandRunner>(
    runner: &R,
) -> Vec<nrr_platform_api::dns::UpstreamDnsServer> {
    let Ok(out) = runner.run_powershell(upstream_dns_script_v6()) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    let mut seen: Vec<nrr_platform_api::dns::UpstreamDnsServer> = Vec::new();
    for line in out.stdout.lines() {
        let mut columns = line.trim_end().split('\t');
        let Some(head) = columns.next() else {
            continue;
        };
        let (index, addr) = match columns.next() {
            Some(addr) => (head.trim().parse::<u32>().ok(), addr.trim()),
            None => (None, head.trim()),
        };
        // A scope suffix (`fe80::1%12`) marks a link-local server.
        let Ok(server) = addr.parse::<std::net::Ipv6Addr>() else {
            continue;
        };
        if server.is_loopback() || server.is_unspecified() || server.is_unicast_link_local() {
            continue;
        }
        if FakeIpPoolConfig::is_default_pool_addr(IpAddr::V6(server)) {
            continue;
        }
        let description = columns.next().unwrap_or_default().trim();
        let friendly_name = columns.next().unwrap_or_default().trim();
        if names_indicate_virtual_machine_network(description, friendly_name) {
            continue;
        }
        seen.push(nrr_platform_api::dns::UpstreamDnsServer {
            interface_index: index,
            server: IpAddr::V6(server),
        });
    }
    seen
}

/// Remove any orphaned NetRuleRouter Mode-B NRPT rule left by a prior crashed
/// Resolver session, so a dead `:53` from a previous run never lingers and
/// breaks all name resolution — plus the debris that breaks it another way: a
/// half-written rule of ours makes the DNS client reject the whole table. Safe to call
/// unconditionally at EVERY boot, regardless of the current enforcement mode.
/// Never touches a VPN client's or an admin's own rule. Returns how many rules
/// went, so the boot log can tell "nothing to clean" from "never ran".
pub fn clear_orphan_redirect<S: NrptRuleStore>(store: &S) -> Result<usize, PlatformError> {
    let own = usize::from(store.delete_rule(NRPT_RULE_KEY)?);
    let exemptions = store.sweep_orphans(NRPT_EXEMPT_MARKER, "")?;
    let kept = store.sweep_orphans(NRPT_KEEP_MARKER, "")?;
    Ok(own + exemptions + kept + store.sweep_orphans(NRPT_MARKER, "")?)
}

/// Boot only. A general NRPT sweep can also run while the endpoint is live.
#[cfg(target_os = "windows")]
pub fn recover_local_doh_at_boot() {
    #[cfg(feature = "lab-managed-doh")]
    if std::env::var("COMPUTERNAME").is_ok_and(|name| name.eq_ignore_ascii_case("W11-VB"))
        && crate::lab_http_doh::recover_orphan().is_err()
    {
        tracing::error!("Local DoH boot recovery incomplete, preserving ownership journal");
    }
}

/// What [`sweep_orphan_dns_state`] took back from a dead instance.
#[derive(Debug)]
pub struct OrphanDnsSweep {
    /// Rules removed, as [`clear_orphan_redirect`] counts them.
    pub nrpt_rules: Result<usize, PlatformError>,
    /// Whether a suffix list of ours was there, as [`release_search_list`] says.
    pub search_list: Result<bool, PlatformError>,
}

impl OrphanDnsSweep {
    /// Both halves succeeded: nothing of ours is known to be left behind.
    pub fn is_clean(&self) -> bool {
        self.nrpt_rules.is_ok() && self.search_list.is_ok()
    }
}

/// Take back the DNS state a dead instance left: the NRPT redirect and the
/// suffix search list. Both halves run whatever the other returned — with the
/// service gone, nothing else would take back the one skipped.
pub fn sweep_orphan_dns_state<S: NrptRuleStore>(
    nrpt: &S,
    search_list: &dyn SearchListStore,
) -> OrphanDnsSweep {
    let nrpt_rules = clear_orphan_redirect(nrpt);
    OrphanDnsSweep {
        nrpt_rules,
        search_list: release_search_list(search_list),
    }
}

/// Echo the namespace our redirect governs iff the OS is ACTUALLY resolving
/// through `listener_ip` (empty stdout otherwise).
///
/// Reads `Get-DnsClientNrptPolicy -Effective` — the table in force — and
/// deliberately not `Get-DnsClientNrptRule`, which reads the configured rules.
/// Windows accepts the write and evaluates the table afterwards; a rule it
/// rejects stays listed as configured, and the rejection surfaces nowhere except
/// a DNS-Client event.
fn effective_policy_script(listener_ip: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop'; \
         Get-DnsClientNrptPolicy -Effective | \
         Where-Object {{ $_.NameServers -contains '{listener_ip}' }} | \
         Select-Object -ExpandProperty Namespace"
    )
}

/// Raised while another program's catch-all shares the table with ours.
static FOREIGN_CATCH_ALL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Slug of the status-card notice for a foreign catch-all.
pub const FOREIGN_CATCH_ALL_SLUG: &str = "dns-foreign-catch-all";

/// What the clients show under `platform.missing.<slug>.*`.
#[must_use]
pub fn reported_slugs() -> Vec<String> {
    slugs_from(&FOREIGN_CATCH_ALL)
}

fn slugs_from(foreign_catch_all: &std::sync::atomic::AtomicBool) -> Vec<String> {
    if foreign_catch_all.load(std::sync::atomic::Ordering::Acquire) {
        vec![FOREIGN_CATCH_ALL_SLUG.to_owned()]
    } else {
        Vec::new()
    }
}

/// Windows NRPT implementation of [`SystemDnsRedirectPort`], generic over the
/// rule store and the [`CommandRunner`] so the redirect/restore/verify flow is
/// testable with fakes. Production wires [`TransactedNrptStore`] and
/// [`PowerShellRunner`].
pub struct NrptDnsRedirect<R: CommandRunner, S: NrptRuleStore> {
    runner: R,
    store: S,
    /// The cache flush, which is an API call rather than a script. It sits
    /// behind the port because the same flush is wanted from elsewhere in the
    /// service, and two ways to flush one cache is how they drift apart.
    cache: Arc<dyn DnsCacheControlPort>,
    /// The global suffix list the catch-all needs beside it; `None` leaves
    /// short names to whatever the machine had.
    search_list: Option<Arc<dyn SearchListStore>>,
    /// A list release left running by [`Self::restore`]; the next sync waits
    /// for it, so the two never interleave.
    pending_release: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The status-card flag for a foreign catch-all; its edge also keeps the
    /// guard's periodic check from repeating the log line.
    foreign_catch_all: &'static std::sync::atomic::AtomicBool,
    /// What the exemption and keep sets last put in the table; `None` until
    /// the first full rewrite, which also clears any leftovers of a prior run.
    exemption_memo: std::sync::Mutex<Option<RuleSet>>,
    keep_memo: std::sync::Mutex<Option<RuleSet>>,
}

type RuleSet = std::collections::BTreeMap<String, Vec<RegistryValue>>;

impl<R: CommandRunner, S: NrptRuleStore> NrptDnsRedirect<R, S> {
    pub fn new(runner: R, store: S) -> Self {
        Self::with_cache_control(runner, store, Arc::new(DefaultDnsCacheControl))
    }

    /// Same, with the cache flush injected — tests use it to observe the flush
    /// without touching the machine's resolver cache.
    pub fn with_cache_control(runner: R, store: S, cache: Arc<dyn DnsCacheControlPort>) -> Self {
        Self {
            runner,
            store,
            cache,
            search_list: None,
            pending_release: std::sync::Mutex::new(None),
            foreign_catch_all: &FOREIGN_CATCH_ALL,
            exemption_memo: std::sync::Mutex::new(None),
            keep_memo: std::sync::Mutex::new(None),
        }
    }

    /// Bring one marked set of rules to `desired`.
    ///
    /// The first call sweeps the marker and writes everything. Later calls
    /// touch only what differs, so a change never opens a window where rules
    /// that stay are absent. Returns (rules in force, rules changed or removed).
    fn apply_rule_set(
        &self,
        marker: &str,
        memo: &std::sync::Mutex<Option<RuleSet>>,
        desired: RuleSet,
        on_write_error: &dyn Fn(&str, &PlatformError),
    ) -> Result<(usize, usize), PlatformError> {
        let mut memo = memo.lock().unwrap_or_else(|p| p.into_inner());
        let mut changed = 0usize;
        let mut now = RuleSet::new();
        let mut prior = match memo.take() {
            Some(prior) => prior,
            None => {
                changed += self.store.sweep_orphans(marker, "")?;
                RuleSet::new()
            }
        };
        for (key, values) in desired {
            if prior.get(&key) == Some(&values) {
                prior.remove(&key);
                now.insert(key, values);
                continue;
            }
            match self.store.write_rule(&key, &values) {
                Ok(()) => {
                    changed += 1;
                    prior.remove(&key);
                    now.insert(key, values);
                }
                Err(error) => on_write_error(&key, &error),
            }
        }
        // What is left of `prior` is no longer wanted. A failed delete stays
        // in the memo so the next pass retries it.
        for (key, values) in prior {
            match self.store.delete_rule(&key) {
                Ok(removed) => changed += usize::from(removed),
                Err(_) => {
                    now.insert(key, values);
                }
            }
        }
        let in_force = now.len();
        *memo = Some(now);
        Ok((in_force, changed))
    }

    fn forget_rule_sets(&self) {
        *self
            .exemption_memo
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        *self.keep_memo.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// Raise the notice (and log once) while somebody else's catch-all shares
    /// the table; drop it when that rule goes, so a return is told again.
    fn report_foreign_catch_all(&self, present: bool) {
        use std::sync::atomic::Ordering;
        if !self.foreign_catch_all.swap(present, Ordering::AcqRel) && present {
            tracing::warn!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-redirect-foreign-catch-all",
                "another program has its own rule sending every DNS name elsewhere; it competes with ours and names may bypass the local resolver",
            );
        }
    }

    /// Keeps a test's notice off the process-wide flag the other tests share.
    #[cfg(test)]
    fn with_notice_flag(mut self, flag: &'static std::sync::atomic::AtomicBool) -> Self {
        self.foreign_catch_all = flag;
        self
    }

    #[must_use]
    pub fn with_search_list(mut self, search_list: Arc<dyn SearchListStore>) -> Self {
        self.search_list = Some(search_list);
        self
    }

    /// Take back our suffix list without holding up the restore that calls
    /// this. Where a write needs a child process (Windows before 10 2004) the
    /// release runs on a thread of its own: the catch-all is already gone, and
    /// a process killed mid-write leaves the note for the next start's sweep.
    fn release_search_list_promptly(&self, store: &Arc<dyn SearchListStore>) {
        if store.writes_in_place() {
            release_logged(store.as_ref());
            return;
        }
        let mut pending = self
            .pending_release
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(running) = pending.take() {
            // No sync has run since it started (a sync waits for it), so it
            // already covers everything there is to release.
            if !running.is_finished() {
                *pending = Some(running);
                return;
            }
            let _ = running.join();
        }
        let list = Arc::clone(store);
        match std::thread::Builder::new()
            .name("nrr-dns-search-list-release".to_string())
            .spawn(move || release_logged(list.as_ref()))
        {
            Ok(running) => *pending = Some(running),
            Err(_) => release_logged(store.as_ref()),
        }
    }

    fn settle_pending_release(&self) {
        let running = self
            .pending_release
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(running) = running {
            let _ = running.join();
        }
    }
}

fn release_logged(store: &dyn SearchListStore) {
    if let Err(error) = release_search_list(store) {
        tracing::warn!(
            target: "nrr::dns-redirect",
            msg_key = "win-dns-search-list-release-failed",
            error = %error,
            "could not take back the DNS suffix search list",
        );
    }
}

impl<R: CommandRunner, S: NrptRuleStore> SystemDnsRedirectPort for NrptDnsRedirect<R, S> {
    #[cfg(all(feature = "lab-http-sys-doh", not(feature = "lab-system-doh")))]
    fn attach_local_https(
        &self,
        answer: nrr_platform_api::dns_redirect::DnsWireAnswer,
    ) -> Result<Option<Box<dyn nrr_platform_api::dns_redirect::LocalDnsHttpsLease>>, PlatformError>
    {
        crate::lab_http_doh::attach(answer)
    }

    #[cfg(feature = "lab-system-doh")]
    fn attach_system_https(
        &self,
        answer: nrr_platform_api::dns_redirect::DnsWireAnswer,
    ) -> Result<Option<Box<dyn nrr_platform_api::dns_redirect::LocalDnsHttpsLease>>, PlatformError>
    {
        crate::lab_http_doh::attach(answer)
    }

    fn redirect_to(&self, listener: SocketAddr) -> Result<RedirectHandle, PlatformError> {
        let ip = listener.ip().to_string();
        self.forget_rule_sets();
        // Debris first: a half-written rule makes the DNS client reject the
        // table our rule is about to join. Only ours is ours to remove.
        let swept = self.store.sweep_orphans(NRPT_MARKER, NRPT_RULE_KEY)?;
        if swept > 0 {
            tracing::warn!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-redirect-orphans-swept",
                swept,
                "removed NRPT rules that would have had the DNS client reject the whole table",
            );
        }
        self.store
            .write_rule(NRPT_RULE_KEY, &nrpt_rule_values(&ip, NRPT_MARKER))?;
        let handle = RedirectHandle {
            marker: NRPT_MARKER.to_string(),
            listener,
        };
        if let Err(error) = self.inspect(&handle) {
            tracing::debug!(target: "nrr::dns-redirect", error = %error, "table scan after write failed");
        }
        // Written is not honoured; `confirm` asks the table in force, which
        // costs a process and so is the caller's to run off the serving path.
        Ok(handle)
    }

    /// Windows accepts the write and evaluates the table afterwards. A query
    /// that could not run is not a refusal: treating it as one would disable
    /// Mode B wherever the cmdlet is unavailable.
    fn confirm(&self, handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
        let verdict = self.verify(handle);
        if let Err(error) = &verdict {
            tracing::warn!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-redirect-verify-unconfirmed",
                error = %error,
                "NRPT redirect installed but could not be confirmed against the \
                 effective policy table; proceeding as armed",
            );
        }
        verdict
    }

    /// Take the catch-all out AND every namespace we stepped out of.
    ///
    /// The exemptions exist only to narrow our own redirect. Left behind
    /// they would keep steering names at servers we no longer watch, which
    /// is a change to the machine outliving the thing that asked for it.
    fn restore(&self, _handle: &RedirectHandle) -> Result<(), PlatformError> {
        self.forget_rule_sets();
        // Without our catch-all there is nothing for the foreign one to compete with.
        self.report_foreign_catch_all(false);
        let swept = self
            .store
            .sweep_orphans(NRPT_EXEMPT_MARKER, "")
            .and_then(|n| Ok(n + self.store.sweep_orphans(NRPT_KEEP_MARKER, "")?));
        let deleted = self.store.delete_rule(NRPT_RULE_KEY);
        // The catch-all is what actually points the OS at us, so its removal
        // decides the outcome; a stuck exemption is reported and not fatal.
        if let Err(error) = swept {
            tracing::warn!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-redirect-exemption-sweep-failed",
                error = %error,
                "could not remove the namespace exemptions",
            );
        }
        if let Some(search_list) = self.search_list.as_ref() {
            self.release_search_list_promptly(search_list);
        }
        deleted.map(drop)
    }

    fn inspect(&self, handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
        let ip = handle.listener.ip().to_string();
        let scan = self
            .store
            .scan(NRPT_RULE_KEY, &nrpt_rule_values(&ip, &handle.marker))?;
        self.report_foreign_catch_all(scan.foreign_catch_all);
        Ok(if scan.ours_intact && scan.damaged == 0 {
            RedirectState::Active
        } else {
            RedirectState::Inactive
        })
    }

    fn verify(&self, handle: &RedirectHandle) -> Result<RedirectState, PlatformError> {
        let ip = handle.listener.ip().to_string();
        let out = self.runner.run_powershell(&effective_policy_script(&ip))?;
        // A query that did not run answers nothing — reporting that as `Inactive`
        // would make "we could not look" indistinguishable from "the OS is not
        // using it", which is the exact conflation this method exists to end.
        if !out.success {
            return Err(PlatformError::Transient {
                operation: "nrpt.verify",
                detail: format!("NRPT policy query failed: {}", out.stderr.trim()),
            });
        }
        // A more-specific rule can point at the same listener while the
        // catch-all is absent. Only the effective root namespace confirms
        // the redirect we installed.
        Ok(if out.stdout.lines().any(|line| line.trim() == ".") {
            RedirectState::Active
        } else {
            RedirectState::Inactive
        })
    }

    /// Replace the whole exemption set with `exemptions`.
    ///
    /// A connection that went away stops claiming its namespace, and a rule
    /// pointing at a resolver that is no longer reachable is worse than no
    /// rule: every name under it would resolve nowhere. Only the difference
    /// is written, so rules that stay are never absent in between.
    fn exempt_namespaces(
        &self,
        exemptions: &[DnsNamespaceExemption],
    ) -> Result<usize, PlatformError> {
        let mut desired = RuleSet::new();
        for exemption in exemptions {
            let servers = exemption
                .servers
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>()
                .join(";");
            if servers.is_empty() {
                continue;
            }
            desired.insert(
                nrpt_exemption_key(&exemption.suffix),
                nrpt_namespace_rule_values(&exemption.suffix, &servers),
            );
        }
        // One unwritable rule must not cost the others: the point of the
        // feature is to stop being in the way, and being half out of the way
        // is still better than being fully in it.
        let (written, changed) = self.apply_rule_set(
            NRPT_EXEMPT_MARKER,
            &self.exemption_memo,
            desired,
            &|key, error| {
                tracing::warn!(
                    target: "nrr::dns-redirect",
                    msg_key = "win-dns-redirect-exemption-write-failed",
                    suffix = %key,
                    error = %error,
                    "could not leave this namespace to its own resolver",
                );
            },
        )?;
        if changed > 0 {
            tracing::info!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-redirect-exemptions-applied",
                removed = changed,
                written,
                "namespaces left to the connections that claim them",
            );
        }
        Ok(written)
    }

    /// Same shape as the exemptions: only the difference is written.
    fn keep_names(&self, names: &[String], listener: SocketAddr) -> Result<usize, PlatformError> {
        let ip = listener.ip().to_string();
        let desired: RuleSet = names
            .iter()
            .map(|name| (nrpt_keep_key(name), nrpt_keep_rule_values(name, &ip)))
            .collect();
        let (written, changed) =
            self.apply_rule_set(NRPT_KEEP_MARKER, &self.keep_memo, desired, &|key, error| {
                tracing::warn!(
                    target: "nrr::dns-redirect",
                    msg_key = "win-dns-redirect-keep-write-failed",
                    host = %key,
                    error = %error,
                    "could not keep this rule host with the resolver",
                );
            })?;
        if changed > 0 {
            tracing::info!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-redirect-keeps-applied",
                removed = changed,
                written,
                "rule hosts inside left namespaces kept with the resolver",
            );
        }
        Ok(written)
    }

    fn keep_short_names(
        &self,
        claimed: &[DnsNamespaceExemption],
        extra: &dyn Fn() -> Vec<String>,
    ) -> Result<(), PlatformError> {
        let Some(search_list) = self.search_list.as_deref() else {
            return Ok(());
        };
        self.settle_pending_release();
        let connections: Vec<String> = claimed.iter().map(|c| c.suffix.clone()).collect();
        match sync_search_list(search_list, &connections, &extra())? {
            SearchListOutcome::Written(suffixes) => tracing::info!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-search-list-written",
                suffixes = %suffixes.join(", "),
                "short names are completed with these suffixes while the redirect is in force",
            ),
            SearchListOutcome::Cleared => tracing::info!(
                target: "nrr::dns-redirect",
                msg_key = "win-dns-search-list-cleared",
                "no connection suffix left to complete short names with; search list cleared",
            ),
            SearchListOutcome::Unchanged | SearchListOutcome::NotOurs => {}
        }
        Ok(())
    }

    fn flush_cache(&self) -> Result<(), PlatformError> {
        // `DnsFlushResolverCache`, not `Clear-DnsClientCache` through
        // PowerShell. This runs inside the service teardown, where it was the
        // only step that spawned a process — and the one that made the stop
        // budget a question at all: the NRPT restore beside it is a single
        // registry delete. The API call is the same flush without the process.
        self.cache
            .flush_resolver_cache()
            .map_err(|error| PlatformError::Transient {
                operation: "nrpt.flush_cache",
                detail: format!("resolver cache flush failed: {error}"),
            })
    }
}

/// Production [`CommandRunner`] over `powershell.exe`. Windows-only; the rest of
/// this module compiles everywhere so the redirect logic stays testable on CI.
#[cfg(target_os = "windows")]
pub struct PowerShellRunner;

/// Longest one NRPT cmdlet may take before it is killed. Generous on purpose: a
/// cold `powershell.exe` plus the WMI round-trip is seconds, and killing a
/// healthy-but-slow call would leave the redirect half-applied.
#[cfg(target_os = "windows")]
const POWERSHELL_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

#[cfg(target_os = "windows")]
impl CommandRunner for PowerShellRunner {
    fn run_powershell(&self, script: &str) -> Result<CommandOutput, PlatformError> {
        let output = crate::bounded_command::output_within(
            std::process::Command::new(crate::system_shell::system_powershell()).args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ]),
            POWERSHELL_BUDGET,
        )
        .map_err(|e| PlatformError::Transient {
            operation: if e.kind() == std::io::ErrorKind::TimedOut {
                "nrpt.powershell.timeout"
            } else {
                "nrpt.powershell.run"
            },
            detail: e.to_string(),
        })?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

#[cfg(target_os = "windows")]
pub use transacted::TransactedNrptStore;

/// The registry mechanism behind [`NrptRuleStore`].
///
/// A rule is written inside one kernel transaction (KTM): the DNS client, which
/// re-reads `DnsPolicyConfig` on every change, sees the rule appear whole at
/// commit and never a half-written one. Measured on the machine that reported
/// the problem: seven separate value writes drew seven "policy table corrupt"
/// events, one transaction held open for a second and a half drew none.
#[cfg(target_os = "windows")]
mod transacted {
    #![allow(unsafe_code)]

    use super::{NrptTableScan, RegistryValue, RegistryValueKind};
    use crate::error::PlatformError;
    use windows::core::{HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CommitTransaction, CreateTransaction, RollbackTransaction,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyTransactedW, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD,
        REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
    };

    /// Where the DNS client keeps locally configured rules.
    const TABLE: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

    /// Rule keys are GUID strings; anything longer is not a rule.
    const MAX_KEY_NAME: usize = 256;

    #[derive(Debug, Default, Clone, Copy)]
    pub struct TransactedNrptStore;

    fn win32(operation: &'static str, code: WIN32_ERROR) -> PlatformError {
        PlatformError::Transient {
            operation,
            detail: format!("win32 error {}", code.0),
        }
    }

    fn rule_path(key: &str) -> HSTRING {
        HSTRING::from(format!("{TABLE}\\{key}"))
    }

    /// An open registry key, closed on drop.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful open/create and is
            // closed exactly once, here.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }

    /// `None` when the key does not exist.
    fn open(path: &HSTRING, operation: &'static str) -> Result<Option<Key>, PlatformError> {
        let mut hkey = HKEY::default();
        // SAFETY: `path` is a valid NUL-terminated wide string and `hkey` a
        // valid out-pointer for the call's duration.
        let code = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &mut hkey) };
        match code {
            ERROR_SUCCESS => Ok(Some(Key(hkey))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            other => Err(win32(operation, other)),
        }
    }

    fn subkeys(table: &Key) -> Result<Vec<String>, PlatformError> {
        let mut names = Vec::new();
        let mut buf = [0u16; MAX_KEY_NAME];
        for index in 0.. {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` outlives the call, `len` reports its capacity in
            // characters and receives the name length.
            let code = unsafe {
                RegEnumKeyExW(
                    table.0,
                    index,
                    PWSTR::from_raw(buf.as_mut_ptr()),
                    &mut len,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                )
            };
            match code {
                ERROR_SUCCESS => names.push(String::from_utf16_lossy(&buf[..len as usize])),
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(win32("nrpt.enumerate", other)),
            }
        }
        Ok(names)
    }

    /// `None` when the value does not exist.
    fn read_value(
        key: &Key,
        name: &str,
    ) -> Result<Option<(REG_VALUE_TYPE, Vec<u8>)>, PlatformError> {
        let name = HSTRING::from(name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut size = 0u32;
        // SAFETY: a size query — no data pointer, `size` receives the length.
        let code =
            unsafe { RegQueryValueExW(key.0, &name, None, Some(&mut kind), None, Some(&mut size)) };
        match code {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => return Ok(None),
            other => return Err(win32("nrpt.read_value", other)),
        }
        let mut data = vec![0u8; size as usize];
        // SAFETY: `data` holds exactly the `size` bytes the query reported.
        let code = unsafe {
            RegQueryValueExW(
                key.0,
                &name,
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut size),
            )
        };
        match code {
            ERROR_SUCCESS => {
                data.truncate(size as usize);
                Ok(Some((kind, data)))
            }
            ERROR_FILE_NOT_FOUND => Ok(None),
            other => Err(win32("nrpt.read_value", other)),
        }
    }

    fn kind_of(value: &RegistryValue) -> REG_VALUE_TYPE {
        match value.kind {
            RegistryValueKind::Sz => REG_SZ,
            RegistryValueKind::MultiSz => REG_MULTI_SZ,
            RegistryValueKind::Dword => REG_DWORD,
        }
    }

    fn holds(key: &Key, expected: &RegistryValue) -> Result<bool, PlatformError> {
        Ok(read_value(key, expected.name)?
            .is_some_and(|(kind, data)| kind == kind_of(expected) && data == expected.data))
    }

    fn delete_tree(path: &HSTRING) -> Result<bool, PlatformError> {
        // SAFETY: `path` is a valid NUL-terminated wide string.
        match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, path) } {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            other => Err(win32("nrpt.delete_rule", other)),
        }
    }

    /// A kernel transaction, rolled back on drop unless committed.
    struct Transaction(HANDLE);

    impl Transaction {
        fn begin() -> Result<Self, PlatformError> {
            // SAFETY: every pointer argument is documented optional (null) and
            // the description may be null.
            let handle = unsafe {
                CreateTransaction(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    PCWSTR::null(),
                )
            }
            .map_err(|e| PlatformError::Transient {
                operation: "nrpt.transaction.begin",
                detail: e.to_string(),
            })?;
            Ok(Self(handle))
        }

        fn commit(self) -> Result<(), PlatformError> {
            // SAFETY: the handle is a live transaction owned by `self`.
            let result = unsafe { CommitTransaction(self.0) };
            let handle = self.0;
            std::mem::forget(self);
            // SAFETY: closed exactly once, after the commit attempt.
            let _ = unsafe { CloseHandle(handle) };
            result.map_err(|e| PlatformError::Transient {
                operation: "nrpt.transaction.commit",
                detail: e.to_string(),
            })
        }
    }

    impl Drop for Transaction {
        fn drop(&mut self) {
            // SAFETY: an uncommitted live transaction; rolling back releases
            // every change made under it, then the handle is closed once.
            unsafe {
                let _ = RollbackTransaction(self.0);
                let _ = CloseHandle(self.0);
            }
        }
    }

    impl super::NrptRuleStore for TransactedNrptStore {
        fn write_rule(&self, key: &str, values: &[RegistryValue]) -> Result<(), PlatformError> {
            let tx = Transaction::begin()?;
            let mut hkey = HKEY::default();
            // SAFETY: the path is a valid wide string, `hkey` a valid
            // out-pointer, the transaction handle live for the call.
            let code = unsafe {
                RegCreateKeyTransactedW(
                    HKEY_LOCAL_MACHINE,
                    &rule_path(key),
                    0,
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    None,
                    &mut hkey,
                    None,
                    tx.0,
                    None,
                )
            };
            if code != ERROR_SUCCESS {
                return Err(win32("nrpt.write_rule", code));
            }
            let rule = Key(hkey);
            for value in values {
                // SAFETY: `rule` is open for writing under the transaction; the
                // data slice outlives the call.
                let code = unsafe {
                    RegSetValueExW(
                        rule.0,
                        &HSTRING::from(value.name),
                        0,
                        kind_of(value),
                        Some(&value.data),
                    )
                };
                if code != ERROR_SUCCESS {
                    return Err(win32("nrpt.write_rule", code));
                }
            }
            // The key must be closed before the commit, or the commit sees an
            // open handle on the transacted key.
            drop(rule);
            tx.commit()
        }

        fn delete_rule(&self, key: &str) -> Result<bool, PlatformError> {
            delete_tree(&rule_path(key))
        }

        fn scan(
            &self,
            key: &str,
            expected: &[RegistryValue],
        ) -> Result<NrptTableScan, PlatformError> {
            let Some(table) = open(&HSTRING::from(TABLE), "nrpt.scan")? else {
                return Ok(NrptTableScan::default());
            };
            let mut scan = NrptTableScan::default();
            for name in subkeys(&table)? {
                let Some(rule) = open(&rule_path(&name), "nrpt.scan")? else {
                    continue;
                };
                if name.eq_ignore_ascii_case(key) {
                    let mut intact = true;
                    for value in expected {
                        intact &= holds(&rule, value)?;
                    }
                    scan.ours_intact = intact;
                } else if read_value(&rule, "Version")?.is_none() {
                    scan.damaged += 1;
                } else if let (Some(name), Some(comment)) = (
                    expected.iter().find(|v| v.name == "Name"),
                    expected.iter().find(|v| v.name == "Comment"),
                ) {
                    scan.foreign_catch_all |= holds(&rule, name)? && !holds(&rule, comment)?;
                }
            }
            Ok(scan)
        }

        fn sweep_orphans(&self, marker: &str, keep: &str) -> Result<usize, PlatformError> {
            let Some(table) = open(&HSTRING::from(TABLE), "nrpt.sweep")? else {
                return Ok(0);
            };
            let ours = super::sz("Comment", marker);
            let mut removed = 0;
            for name in subkeys(&table)? {
                let path = rule_path(&name);
                let Some(rule) = open(&path, "nrpt.sweep")? else {
                    continue;
                };
                let has_version = read_value(&rule, "Version")?.is_some();
                let mut our_marker = false;
                for marker in super::OUR_MARKERS {
                    our_marker |= holds(&rule, &super::sz("Comment", marker))?;
                }
                let carries = holds(&rule, &ours)?;
                drop(rule);
                if super::sweep_takes(&name, has_version, our_marker, carries, keep)
                    && delete_tree(&path)?
                {
                    removed += 1;
                }
            }
            Ok(removed)
        }
    }
}

#[cfg(test)]
mod tests;
