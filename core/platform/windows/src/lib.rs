//! `nrr-platform-windows` — Windows platform apply layer.
//!
//! ## Dependency direction
//!
//! ```text
//! nrr-platform-windows → nrr-shared
//! ```
//!
//! Forbidden dependencies (enforced by `tests/dependency_boundary.rs`):
//! `nrr-application`, `nrr-service-runtime`, `nrr-desktop-gui`,
//! `nrr-desktop-tray`, `nrr-launcher`, `nrr-mock-backend`.
//!
//! `nrr-service-runtime` consumes this crate, not the other way around.
//!
//! ## `unsafe` policy
//!
//! Win32 FFI calls require `unsafe`. All `unsafe { }` blocks are:
//! - ≤ 10 lines
//! - preceded by a `// SAFETY:` comment explaining the invariant
//! - located in `windows_api.rs` only (production impl)
//! - never contain business logic
//!
//! The workspace `#[deny(unsafe_code)]` lint is overridden per-file with
//! `#[allow(unsafe_code)]` at the top of `windows_api.rs`, where the real
//! Win32 FFI lives.
//!
//! ## Module layout
//!
//! | Module | Implements |
//! |--------|------------|
//! | `wfp_backend` | `EnforcementBackend` — reconciles the neutral plan onto WFP |
//! | `wfp`      | `WfpSession`, `WfpTransactionGuard` (RAII) |
//! | `routing`  | `RoutingTransaction` — compensating-action batch |
//! | `adapters` | `AdapterMonitor` — realtime adapter events |
//! | `windows_api` | `WindowsApiPort` trait + impls |
//! | `error`    | `PlatformError`, `ErrorClass` |
//! | `types`    | `RouteEntry`, `WfpFilterSpec`, `ApplyActionPlan`, … |
//! | `interface_manager` | Adapter enumeration |

pub mod adapter_inventory;
pub mod adapters;
/// The block a reboot leaves for a signed-in person until the first pass.
pub mod boot_guard;
// Rules by program path: real places, folder listings, ReadDirectoryChangesW.
pub mod app_folders;
// IfType / medium / hardware flag -> the neutral facts the kind is decided from.
mod adapter_kind;
#[cfg(test)]
mod alloc_count;
pub mod app_path_resolver;
pub mod autostart;
pub mod browser_dns_settings;
pub mod browser_extension_inventory;
#[cfg(windows)]
pub mod browser_settings_launcher;
// Runs a system tool under a budget, draining its pipes while it runs.
#[cfg(windows)]
mod bounded_command;
// Keeps a panic in an OS callback from aborting the process.
#[cfg(feature = "browser-stub")]
pub mod browser_stub;
#[cfg(windows)]
mod callback_guard;
pub mod conn_observe;
pub mod constants;
pub mod dns;
#[cfg(all(windows, feature = "lab-http-sys-doh"))]
mod lab_http_doh;
// DHCP and VPN clients change DNS settings without a link or route event.
pub mod dns_config_change;
pub mod dns_observe;
// Is an adapter absent, or here and refusing to start? The enumeration
// reports both as nothing; the configuration manager can tell them apart.
pub mod device_status;
pub mod dns_redirect;
// Which connection claims which DNS namespace. Read from the per-interface
// TCP/IP parameters, where a corporate VPN leaves it on connect.
pub mod dns_scope;
// System32 and the executable's directory only; called first in every `main`.
pub mod dll_search;
// One-shot UAC elevation of a single command, for the administrative console.
// The session-long privileged channel the GUI uses is a different mechanism and
// lives in `apps/desktop/broker`.
#[cfg(windows)]
pub mod elevation;
pub mod error;
// The one real-time ETW session scaffold every ETW consumer here starts through.
pub(crate) mod etw_session;
// Operator-facing Windows event log (install-time source registration + the
// runtime sink behind `SystemEventLogPort`).
pub mod event_log;
pub mod fail_closed;
// Granting the caller read on ONE file the service produced (diagnostics
// archive), without opening the service's data directory. `#![cfg]` inside.
pub mod file_handoff;
// Windows TUN mechanism on WireGuard LLC's signed Wintun driver, plus the
// third-party integrity report the GUI shows.
pub mod fake_ip;
#[cfg(target_os = "windows")]
mod tun_network_name;
// VPN self-heal mechanism: name the process that owns a relayed TCP flow via
// the OS connection table.
pub mod flow_owner;
pub mod hosts_file;
pub mod interface_manager;
pub mod interface_rows;
#[cfg(windows)]
pub mod source_link;
// Windows octet-counter source over `GetIfTable2`.
pub mod interface_traffic;
pub mod key_store;
// Windows lowering of the neutral `EnforcementPlan` into WFP filters (see the
// module doc).
pub mod lower_windows;
// The machine-scope environment for a process elevated on a user's behalf.
#[cfg(windows)]
pub mod machine_environment;
#[cfg(windows)]
pub mod managed_owner;
pub mod network_change;
pub mod service_set_change;
/// The Windows `EnforcementBackend` — the neutral plan reconciled onto WFP.
pub mod wfp_backend;
// Per-user environment mechanism behind
// `nrr_platform_api::path_registration::PathRegistrationPort` — appends the
// administrative console's directory to `HKCU\Environment`'s `Path` value and
// broadcasts the change. The planning logic is generic over the store, so it
// compiles and is tested on every host; only the registry backend is Win32.
pub mod path_registration;
// Create / take a file in a user-writable directory without following a link
// swapped in by that user.
#[cfg(windows)]
pub mod pinned_file;
/// Windows mechanism for pointing this process's error stream at a file, so a
/// process started by another process stops writing into its parent's log.
pub mod process_error_stream;
// Process starts from ETW behind the neutral `ProcessLineagePort`: who launched
// a blocked program.
pub mod process_lineage;
// How another process was started, so a rule by folder follows its scripts.
pub mod process_launch;
// The folders and search path a rule may not deny or route over the tunnel.
#[cfg(windows)]
pub mod protected_places;
pub mod reachability;
// ICMP echo with a chosen hop limit and source address.
pub mod icmp_echo;
pub mod routing;
// SCM mechanism behind `nrr_platform_api::service_control::ServiceControlPort`.
// Windows-only: the module talks to the Service Control Manager.
#[cfg(windows)]
pub mod service_control;
// The administrators-only copy of the service binary an install from a
// user-writable folder registers instead.
#[cfg(windows)]
pub mod service_placement;
// Named-kernel-mutex mechanism behind
// `nrr_platform_api::single_instance::SingleInstancePort`.
#[cfg(windows)]
pub mod single_instance;
// Fake-IP mechanism behind `nrr_platform_api::fake_ip::stale_flows::StaleFlowReset`:
// tears down TCP flows a restart left pointing at now-dead fake addresses.
pub mod stale_flows;
// Local civil-time offset (traffic ledger keys rows by the user's local day).
/// The agreement accepted on an installer's licence page, as the installer
/// recorded it.
pub mod installer_agreement;
pub mod local_time;
// A child's missing-DLL failure as an exit code rather than the system's box,
// and the parent's own error box.
pub mod loader_failure;
pub mod system_info;
/// Windows implementation of the system display-language probe.
pub mod system_locale;
#[cfg(windows)]
pub mod system_shell;
/// Windows implementation of the system light/dark probe.
pub mod system_theme;
// Whether a path a privileged process relies on is out of reach of ordinary
// accounts, and making the service data tree so.
#[cfg(windows)]
pub mod trusted_location;
// The tray started in a user's session as one notice about a site.
#[cfg(windows)]
pub mod site_notice;
pub mod types;
// VirtualBox machines of this user and whether the host carries its network.
pub mod vm_inventory;
// Windows VPN-client discovery (processes + Uninstall registry).
// `#![cfg(target_os = "windows")]` inside the module file.
pub mod vpn_discovery;
// Windows application-group discovery (VMs/emulators + P2P): processes +
// Uninstall registry + kernel-NAT service keys.
pub mod app_group_discovery;
pub mod wfp;
// Opt-in browser-history read (Chrome/Edge/Firefox History SQLite → visited
// hostnames). The SQLite read is shared (`nrr-sqlite-support`); compiles
// cross-platform (discovery finds nothing off-Windows: NoBrowsersFound).
pub mod win32_browser_history;
pub mod win32_ffi;
pub mod windows_api;

pub use win32_browser_history::WindowsBrowserHistoryRead;

pub use adapters::{
    classify_availability, is_virtual_adapter, AdapterAvailability, AdapterAvailabilityChange,
    AdapterEventSource, AdapterInfo, AdapterMonitor, IfOperStatus, InterfaceType,
    MockAdapterEventSource, WindowsApiAdapterSource,
};
#[cfg(target_os = "windows")]
pub use app_group_discovery::WindowsAppGroupDiscovery;
#[cfg(target_os = "windows")]
pub use app_path_resolver::WindowsAppPathResolver;
pub use app_path_resolver::{AppPathResolver, MockAppPathResolver, NoopAppPathResolver};
#[cfg(target_os = "windows")]
pub use autostart::ProductionAutostartRegistry;
pub use autostart::{
    AutostartCurrentState, AutostartError, AutostartHelper, AutostartRegistryPort,
    MockAutostartRegistry, AUTOSTART_SUBKEY, AUTOSTART_VALUE_NAME,
};
pub use conn_observe::egress::{
    classify_role, ifindex_for_local_addr, resolve_egress, EgressInterface, EgressRole,
};
#[cfg(target_os = "windows")]
pub use conn_observe::etw_tcpip::EtwKernelNetworkObserver;
#[cfg(target_os = "windows")]
pub use conn_observe::wfp_events::WfpConnectionObserver;
pub use conn_observe::{
    ConnectionObservation, ConnectionObservationSource, ConnectionVerdict,
    MockConnectionObservationSource, TransportProtocol,
};
#[cfg(target_os = "windows")]
pub use dns::WindowsDnsCacheControl;
#[cfg(target_os = "windows")]
pub use dns::WindowsDnsCacheRead;
pub use dns::{
    DnsCacheControlPort, DnsCacheFlushError, DnsCacheReadError, DnsCacheReadPort,
    MockDnsCacheControl, MockDnsCacheRead, NoopDnsCacheControl, NoopDnsCacheRead,
    OsCachedResolution,
};
pub use dns_observe::{DnsObservation, DnsObservationSource, MockDnsObservationSource};
pub use error::{ErrorClass, PlatformError};
pub use fail_closed::{is_exempt_from_blocking, BlockReason};
pub use hosts_file::{
    default_hosts_path, normalize_hostname, parse_hosts_map, HostsFileReader, HostsPin,
    OsHostsFileReader, StaticHostsFileReader,
};
pub use interface_rows::{
    apply_external_probe, build_derived_assessment, build_observed_facts, external_probe_target,
    fallback_rows, unknown_recommendation, BasicAvailabilityStatus, DerivedInterfaceAssessment,
    InterfaceRouteRow, InterfaceRowsPort, InterfacesDataSource, ObservedInterfaceFacts,
    RouteRoleRecommendation, WindowsInterfaceRows,
};
#[cfg(windows)]
pub use key_store::WindowsDpapiKeyStore;
pub use key_store::{generate_signing_key, InMemKeyStore, KeyStore, SIGNING_KEY_BYTE_LEN};
pub use nrr_platform_api::app_group_discovery::{
    classify_app, AppDiscoverySource, AppGroupDiscoveryPort, AppGroupKind, AppGroupTab,
    DiscoveredApp, MockAppGroupDiscovery, NoopAppGroupDiscovery,
};
pub use nrr_platform_api::vpn_discovery::{
    looks_like_vpn, MockVpnDiscovery, NoopVpnDiscovery, VpnCandidate, VpnCandidateSource,
    VpnDiscoveryPort,
};
#[cfg(target_os = "windows")]
pub use process_lineage::EtwProcessLineage;
pub use types::{
    ApplyActionPlan, RouteEntry, RoutingAction, WfpAction, WfpFilterAction, WfpFilterId,
    WfpFilterRecord, WfpFilterSpec, WfpLayerKey,
};
#[cfg(target_os = "windows")]
pub use vm_inventory::WindowsVmInventory;
#[cfg(target_os = "windows")]
pub use vpn_discovery::WindowsVpnDiscovery;
// NT-device → Win32 path mapping for WFP-sourced process paths: the
// learned-VPN-client sink re-enters the enforcement layer, whose
// `ALE_APP_ID` builder needs the drive-letter form.
#[cfg(target_os = "windows")]
pub use win32_ffi::app_id::{win32_path_from_nt_path, win32_path_from_nt_path_cached};
// `RouteTablePort` is the neutral half of the old single port; re-exported
// here so Windows code names one crate, exactly as before the split.
pub use windows_api::{
    MockWindowsApi, ProductionWindowsApi, RouteTablePort, WfpEnginePort, WindowsApiPort,
};
