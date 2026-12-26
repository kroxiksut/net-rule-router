//! Neutral platform-port API.
//!
//! This crate is the OS-agnostic seam between the transport/decision layers
//! (`service-runtime`, which is pure policy) and the per-OS mechanism backends
//! (`nrr-platform-windows` today; `-linux` / `-macos` later). It holds only the
//! **definitions** — port traits and their neutral value types — that both sides
//! share. Concrete implementations (Win32 / nftables / pf) live in the backend
//! crates and `impl` these traits.
//!
//! ## Invariants
//!
//! - **No OS-specific dependencies.** This crate must compile on every target;
//!   it never links `windows`, `nftables`, or any platform SDK. A trait signature
//!   here uses only `std` + neutral domain/shared types.
//! - **Definitions, not logic.** Decision logic (hysteresis, policy) stays in
//!   `domain`/`service-runtime`; only the mechanism boundary is declared here.
//!
//! Ports are re-exported from the backend for source compatibility, so the
//! Windows build never changes behaviour while the seam is carved.

pub mod active_principals;
pub mod adapter_inventory;
pub mod adapters;
// Which programs a rule by path covers: places, real paths, bounded listings
// and folder watches.
pub mod app_folders;
pub mod app_group_discovery;
pub mod app_path_resolver;
/// Asking whether a caller may perform a privileged operation — the neutral
/// question; polkit and its peers are the per-OS answer.
pub mod authorization;
pub mod autostart;
// Opt-in browser-history read (visited hostnames → seed rule-matching hosts
// into the FQDN cache, closing the pre-service-start blind spot). Neutral
// port; per-OS mechanism in the platform crates.
pub mod browser_dns_settings;
pub mod browser_extension_inventory;
pub mod browser_history;
pub mod browser_service;
pub mod browser_settings_launcher;
pub mod conn_observe;
// Is an adapter absent, or here and refusing to start? The ordinary
// enumeration cannot tell the two apart, and they need opposite advice.
pub mod device_status;
pub mod dns;
// A caller-side deadline over any resolver: the platform ones answer
// synchronously and cannot be cancelled.
pub mod dns_budget;
// DNS settings can change with no link or route moving; this feed says so.
pub mod dns_config_change;
pub mod dns_observe;
pub mod dns_redirect;
// Server enumeration may be a child process; its answer lives until the
// network changes.
pub mod dns_servers_cache;
// Which connection claims which DNS namespace. A corporate VPN says this
// itself over DHCP, so the user never has to know their own domain.
pub mod dns_scope;
// The neutral cross-OS enforcement data model. Deliberately NOT crate-root
// re-exported until a lowering path consumes it, so it stays inert until wired
// in.
pub mod enforcement;
// Re-run one command with administrator rights and wait for it. The mechanisms
// differ in a way callers cannot ignore — UAC starts a process that does NOT
// get the caller's console, `pkexec` keeps it — so the port states which of the
// two it is rather than pretending they are the same.
pub mod elevation;
pub mod error;
// Whether a file under the machine state root was placed by an administrator:
// an unprivileged reader believes it only then. Ownership is read per-OS.
pub mod admin_authored;
// Who may reach the service's data tree: the plan each OS lockdown applies.
pub mod data_tree_access;
// Per-adapter external (reflexive) address discovery over STUN. Portable as
// written — the transport is `std::net` and the codec is pure bytes — so there
// is no per-OS mechanism to hide behind a trait here.
pub mod external_ip;
pub mod fail_closed;
// Handing ONE file the service produced to the user who asked for it, without
// opening the service's data directory to them.
pub mod file_handoff;
// The neutral fake-IP contract: address pool + hostname<->fake-address map,
// the scope policy (who gets a fake address), and the `TunAdapterPort` seam
// whose mechanism is per-OS (Wintun / `/dev/net/tun` / `utun`). Pure and
// testable on every platform.
pub mod fake_ip;
pub mod hosts_file;
// One ICMP echo with a chosen hop limit and source (ping/traceroute over a link).
pub mod icmp_echo;
pub mod interface_rows;
// Neutral per-interface octet-counter port. Mechanism is per-OS (`GetIfTable2`
// / `/proc/net/dev` / `if_data`); this holds the value type + trait only.
// Consumed by `nrr-domain::traffic_accountant`.
pub mod interface_traffic;
// Local civil-time offset port: the traffic ledger keys rows by the user's
// LOCAL day; only the OS knows the machine's time zone.
pub mod key_store;
pub mod local_time;
pub mod observation_clock;
// The end-user agreement an installer's licence page recorded as accepted.
pub mod installer_agreement;
// Interactive sign-in port: policy is per-principal, so anything enforcing on a
// user's behalf waits for one — event-driven, because the sign-in happens
// inside the logon phase where an early arm costs the user a frozen screen.
pub mod logon_session;
pub mod managed_owner;
pub mod net_change;
pub mod network_change;
pub mod service_set_change;
// The service's own sockets, tagged so machine-scope filters let them through.
pub mod own_route_writes;
pub mod own_traffic;
// A probe held to the adapter its source address belongs to.
pub mod source_link;
// Make a directory reachable by name from the user's shell (the administrative
// console's directory on PATH). The decision — is it already there, what does
// the list become — is pure and lives here; the mechanism is per-OS (per-user
// environment store on Windows, a shell start-up file on Unix).
pub mod path_registration;
// The console's folder on the user's PATH: the state and the two actions every
// client offers, over the per-OS registration port.
pub mod console_path;
// Where the production service keeps state and operational logs. The leaf comes
// from the product identity, the OS shape (`%ProgramData%` / FHS split) is this
// crate's business — declared once so a rename cannot land in one place only.
pub mod paths;
// Suspend/resume. The OS notifications that fire while the machine sleeps are
// gone by the time we run again, so this is the only way to learn a wake
// happened; the mechanism is per-OS, the reaction is neutral.
pub mod power;
// Who started a blocked program. The walk over recorded starts is neutral; where
// the starts come from (ETW, procfs) is per-OS.
pub mod process_lineage;
// Which file a process runs as a script, read from how it was started. The
// reading is neutral; reading another process is per-OS.
pub mod process_launch;
// Where a process's own unstructured error output ends up. The decision (which
// file) is the caller's; the mechanism (std-handle table / file descriptor) is
// per-OS.
pub mod process_error_stream;
// Where the machine keeps the programs a rule may not deny or send over the
// additional route; the verdict is the domain's.
pub mod protected_places;
pub mod reachability;
// The route table + adapters half of the old `WindowsApiPort` — the part
// every OS can implement.
pub mod route_lowering;
// Which rows of a route table are ours, for every reader with no record of
// what it installed: the service, the reset verb and both OS uninstalls.
pub mod route_signature;
pub mod route_table;
pub mod routing;
// Register / remove / start / stop / inspect the background service. The OS
// backends implement it over SCM (Windows) and systemd (Linux); the console and
// the service binary's own verbs code against the trait.
pub mod service_control;
// Whether an install registers its binary in place or a copy kept where only
// administrators can change it, and what to do about a copy already there.
pub mod service_placement;
// Telling a signed-in user of a site that does not open while none of their
// surfaces runs. The decision is neutral; starting their tray is per-OS.
pub mod session_notice;
// Session-scoped single-instance claim for the desktop surfaces. A kernel
// object on Windows, a socket in the private runtime directory on Linux —
// anything deleting a file does not end and the OS releases when the owner dies.
pub mod single_instance;
// The host's operator log (Windows event log; the journal on Linux, which needs
// no implementation because stdout already lands there).
pub mod system_event_log;
// The host's display language; same reasoning as the theme probe below.
pub mod system_locale;
// The host's light/dark preference. A port because the probe is OS mechanism,
// not a neutral computation.
pub mod system_theme;
// Attribution + provenance of the third-party binaries we ship (today:
// WireGuard LLC's signed `wintun.dll` on Windows). Neutral descriptors +
// verdict derivation; the hashing/signature MECHANISM is per-OS.
pub mod third_party;
// The servers kernel tunnels reach, which no route names.
pub mod tunnel_endpoints;
pub mod types;
// Which link is the machine's way out, by the route table rather than a name.
pub mod uplink;
// A hypervisor's machines and what their network adapters mean for routing.
pub mod vm_inventory;
// VPN-client discovery port (processes + installed programs →
// user-confirmable candidates), replacing the silent `*vpn*` glob.
pub mod vpn_discovery;
pub mod wfp;
// Behavioral equivalence over `WfpFilterSpec`, the oracle the relocated
// `lower_windows` codegen is checked against (weight/id ignored). Pure +
// neutral; reachable by both service-runtime (current codegen) and the future
// platform-windows `lower_windows`.
pub mod wfp_behavioral;
pub mod wfp_slotting;
pub mod windows_api;

// Crate-root re-exports of the NEUTRAL surface, mirroring the
// `nrr-platform-windows` crate root so consumers (`service-runtime`,
// `mock-backend`) can write `nrr_platform_api::RouteEntry` exactly as they
// wrote `nrr_platform_windows::RouteEntry`. Windows-only concretes
// (ProductionWindowsApi, the WFP enforcement backend, fail_closed,
// the Etw*/Wfp*/Dpapi impls, the live adapter enumeration) are
// intentionally NOT re-exported here — they live only in the Windows backend
// and are consumed under `#[cfg(windows)]`.
pub use adapters::{
    classify_availability, description_matches_virtual_software, is_virtual_adapter,
    AdapterAvailability, AdapterAvailabilityChange, AdapterEventSource, AdapterInfo,
    AdapterMonitor, IfOperStatus, InterfaceType, MockAdapterEventSource,
};
pub use app_group_discovery::{
    classify_app, guest_network_bypasses_process, merge_discovered, AppDiscoverySource,
    AppGroupDiscoveryPort, AppGroupEntry, AppGroupKind, AppGroupTab, DiscoveredApp,
    MockAppGroupDiscovery, NoopAppGroupDiscovery, APP_GROUP_DICTIONARY,
};
pub use app_path_resolver::{AppPathResolver, MockAppPathResolver, NoopAppPathResolver};
pub use autostart::{
    AutostartCurrentState, AutostartError, AutostartHelper, AutostartRegistryPort,
    MockAutostartRegistry,
};
pub use conn_observe::egress::{
    classify_role, ifindex_for_local_addr, resolve_egress, EgressInterface, EgressRole,
};
pub use conn_observe::{
    ConnectionObservation, ConnectionObservationSource, ConnectionVerdict,
    MockConnectionObservationSource, TransportProtocol,
};
pub use dns::{
    DnsCacheControlPort, DnsCacheFlushError, DnsCacheReadError, DnsCacheReadPort,
    MockDnsCacheControl, MockDnsCacheRead, NoopDnsCacheControl, NoopDnsCacheRead,
    OsCachedResolution,
};
pub use dns_observe::{DnsObservation, DnsObservationSource, MockDnsObservationSource};
pub use error::{ErrorClass, MutationIntent, PlatformError};
pub use external_ip::{probe_external_ipv4_batch, ExternalIpProbeOutcome};
pub use fail_closed::{is_exempt_from_blocking, BlockReason};
pub use fake_ip::{
    FakeIpAllocator, FakeIpBinding, FakeIpError, FakeIpPoolConfig, FakeIpScope, FakeIpVerdict,
    FlowOwnerLookup, MockFlowOwnerLookup, MockTunAdapter, NoopFlowOwnerLookup, NoopTunAdapter,
    RealIpReason, TunAdapterConfig, TunAdapterPort, TunControl, TunDevice,
};
pub use hosts_file::{
    default_hosts_path, normalize_hostname, parse_hosts_map, HostsFileReader, HostsPin,
    OsHostsFileReader, StaticHostsFileReader,
};
pub use interface_rows::{
    apply_external_probe, build_derived_assessment, build_observed_facts, external_probe_target,
    fallback_rows, unknown_recommendation, BasicAvailabilityStatus, DerivedInterfaceAssessment,
    InterfaceRouteRow, InterfaceRowsPort, InterfacesDataSource, MockInterfaceRows,
    ObservedInterfaceFacts, PlaceholderInterfaceRows, RouteRoleRecommendation,
};
pub use interface_traffic::{
    InterfaceCounterSource, InterfaceCounters, MockInterfaceCounterSource,
    NoopInterfaceCounterSource,
};
pub use key_store::{generate_signing_key, InMemKeyStore, KeyStore, SIGNING_KEY_BYTE_LEN};
pub use local_time::{local_epoch_day, FixedTimeZone, LocalTimeZonePort, UtcTimeZone};
pub use path_registration::{
    decide_path_registration, list_contains_directory, path_entries, render_entry,
    MockPathRegistration, PathDecision, PathListStyle, PathRegistrationError, PathRegistrationPlan,
    PathRegistrationPort, PathRegistrationReport, PathRegistrationRequest, PathRegistrationStep,
    PathScope,
};
pub use power::{
    NoopPowerEventObserver, PowerEvent, PowerEventCallback, PowerEventObserver,
    PowerEventSubscription,
};
pub use process_lineage::{
    LineageCoverage, NoopProcessLineage, ProcessLineagePort, ProcessStartRing,
};
pub use third_party::{
    IntegrityVerdict, MockThirdPartyIntegrity, NoopThirdPartyIntegrity, SignatureStatus,
    ThirdPartyComponent, ThirdPartyComponentStatus, ThirdPartyIntegrityPort,
    THIRD_PARTY_BINARY_COMPONENTS, WINTUN_COMPONENT,
};
pub use types::{
    ApplyActionPlan, RouteEntry, RoutingAction, WfpAction, WfpFilterAction, WfpFilterId,
    WfpFilterRecord, WfpFilterSpec, WfpLayerKey,
};
pub use vm_inventory::{
    classify_bindings, GuestDnsAdvice, Hypervisor, HypervisorInventory, MockVmInventory,
    NatAdapter, NatBinding, NoopVmInventory, VirtualMachine, VmAdapter, VmAttachment,
    VmControlError, VmInventoryPort,
};
pub use vpn_discovery::{
    looks_like_vpn, merge_candidates, vpn_client_class, MockVpnDiscovery, NoopVpnDiscovery,
    VpnCandidate, VpnCandidateSource, VpnClientClass, VpnDiscoveryPort, VPN_CONSUMER_KEYWORDS,
    VPN_CORPORATE_KEYWORDS,
};
// `RouteEntry` carries a `RouteTableRef`, so re-export it at the crate root
// next to `RouteEntry` (consumers construct `RouteEntry` with
// `RouteTableRef::Main` on the Windows path).
pub use enforcement::RouteTableRef;
pub use windows_api::{MockWindowsApi, WindowsApiPort};
