//! The platform capability descriptor emitted into the QML context so the
//! GUI renders **capability-driven**: a section keyed off a feature is
//! shown only when `supports.<feature>` is true, instead of the GUI
//! branching on `Qt.platform.os`. This keeps OS knowledge in Rust (behind
//! the platform policy/mechanism seam) and lets a less-capable OS degrade
//! gracefully by flipping a flag, with no QML logic change.
//!
//! Cross-OS: [`PlatformProfile::current`] is `cfg`-gated so each OS reports its
//! own enforcement/service/elevation backends and feature set. Windows is the
//! fully-featured reference; Linux/macOS values are provisional placeholders
//! until their enforcement backends land, and are intentionally conservative
//! (a capability the port does not implement yet is `false`).

use serde::Serialize;

/// OS-specific capability descriptor for the running platform.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformProfile {
    /// `"windows"` | `"linux"` | `"macos"`.
    pub os: &'static str,
    /// The packet-filter mechanism backing enforcement:
    /// `"wfp"` (Windows) | `"nftables"` (Linux) | `"pf"` (macOS).
    pub enforcement_backend: &'static str,
    /// Background-service integration model:
    /// `"scm"` | `"systemd"` | `"launchd"`.
    pub service_model: &'static str,
    /// Privilege-elevation broker:
    /// `"uac"` | `"polkit"` | `"authorization-services"`.
    pub elevation_model: &'static str,
    /// The OS `hosts`-file path for this platform, so the GUI can reveal it (the hosts file redirects/blocks names BEFORE
    /// NRR sees traffic; a user diagnosing "my rule host resolves to loopback"
    /// needs to find it). Mirrors
    /// `nrr_platform_api::hosts_file::default_hosts_path` — a drift-guard test
    /// in `nrr-platform-api` asserts they agree on the running OS. Computed in
    /// Rust so QML never branches on `Qt.platform.os` for the path.
    pub hosts_file_path: String,
    /// Per-feature availability. A GUI section keyed off a feature is hidden
    /// (or shown disabled with an explanation) when its flag is `false`.
    pub supports: PlatformSupports,
}

/// The Windows OS `hosts`-file path. Reads `SystemRoot` at call time (set on
/// every Windows session), falling back to the canonical install path. Kept in
/// sync with `nrr_platform_api::hosts_file::default_hosts_path` by a drift-guard
/// test there. String-built (not `PathBuf`) so the value is identical whether
/// this constructor runs on a Windows or a non-Windows (test) build.
fn windows_hosts_path() -> String {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| String::from(r"C:\Windows"));
    format!(r"{system_root}\System32\drivers\etc\hosts")
}

/// The Unix (Linux/macOS) OS `hosts`-file path.
fn unix_hosts_path() -> String {
    String::from("/etc/hosts")
}

/// Does a hosts-file CONTENT contain any effective
/// mapping entry (an IP followed by at least one hostname), as opposed to
/// comments and blank lines only? Pure classifier (no I/O — the caller reads
/// the file; on a stock Windows the file is comments-only and the GUI hides
/// the hosts affordances entirely). Loopback/`0.0.0.0` entries COUNT as
/// entries: ad-block style hosts lists are exactly the case the hosts-bypass
/// setting exists for.
pub fn hosts_content_has_entries(content: &str) -> bool {
    content.lines().any(|line| {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut tokens = line.split_whitespace();
        match tokens.next() {
            Some(first) => first.parse::<std::net::IpAddr>().is_ok() && tokens.next().is_some(),
            None => false,
        }
    })
}

/// Per-feature availability flags. Each corresponds to an OS-specific
/// capability the GUI can gate a section on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformSupports {
    /// Kill-switch / leak protection (fail-closed packet blocking).
    pub kill_switch: bool,
    /// Per-application routing (steer a process to the additional adapter).
    pub app_routing: bool,
    /// Passive DNS observation (learn a rule host's IPs from system DNS).
    pub dns_observe: bool,
    /// Local DNS resolver (Mode B — enforce-before-connect).
    pub dns_resolver: bool,
    /// Per-site virtual addresses (fake-IP) on top of the local resolver.
    /// Mirrors whether this OS's TUN port can open an adapter; a drift guard in
    /// the per-OS platform crate holds the two together.
    pub fake_ip: bool,
    /// Bypass the hosts file when resolving rule hosts to routable IPs.
    pub hosts_pin: bool,
    /// A privileged background service that keeps enforcing while the GUI is
    /// closed.
    pub background_service: bool,
    /// Launch-on-login autostart integration.
    pub autostart: bool,
    /// The service exposes its stability/behaviour config (IPC accept policy,
    /// verbose logging, enforcement mode, fake-IP, DNS options) for reading and
    /// writing. Where the supervisor holds the defaults and never reads the
    /// stored row, the GUI must not offer settings nothing will apply.
    pub service_stability_config: bool,
    /// Verbose service logging can be switched on for a window from the GUI.
    /// Separate from `service_stability_config`: a service that applies none
    /// of the other stability settings may still apply this one.
    pub verbose_logging: bool,
    /// Local network segments can be exempted from leak protection by name.
    /// Needs the route coordinator that discovers and enforces them.
    pub local_network_exceptions: bool,
    /// Traffic the machine forwards — WSL, containers, virtual machines — can
    /// be kept under the leak guard while the tunnel is down.
    pub forwarded_traffic_guard: bool,
    /// Blocked-connection notices: the per-SID journal, its mutes, and the
    /// offer to re-route a blocked destination. Fed by the connection observer.
    pub block_notices: bool,
    /// An administrator can restart a broken audit chain. The restart is sealed
    /// with the service's integrity key; a daemon that holds none cannot tell
    /// its own restart from a forged one, so it refuses every restart.
    pub audit_chain_restart: bool,
    /// The connection trace can be written to the service's operational log.
    /// Where the observer only feeds the in-memory panel, the GUI does not
    /// offer a switch that would write nothing.
    pub conn_trace_log: bool,
    /// The service can be registered to start only when the app opens. Where
    /// nothing would start it then, a unit that does not start at boot never
    /// runs, so the GUI offers start-with-the-system alone.
    pub service_start_on_app_launch: bool,
    /// The service can start the user's own tray to tell of a site that does
    /// not open while no surface of theirs is running. Where it cannot, the
    /// notice waits for the next surface and the setting is not offered.
    pub site_notice_without_tray: bool,
    /// Open the fixed Chrome DNS settings page from an interactive client.
    pub open_chrome_settings: bool,

    // ── Capability INVERSIONS ────────────────────────────────────────────────
    // Unlike the flags above (a Windows superset that other OSes may lack),
    // these are genuine inversions where an OS has something Windows does NOT.
    // They MUST mirror `nrr_platform_api::enforcement::EnforcementCapabilities`
    // — that is the SSOT, but `nrr-shared` sits below `nrr-platform-api` in the
    // dependency graph and cannot import it, so the values are duplicated here
    // and a drift-guard test in `nrr-platform-api` asserts the two agree.
    /// Route traffic per OS user with no kernel driver (Linux `ip rule
    /// uidrange → table`). Windows Free cannot (`false`).
    pub per_user_routing: bool,
    /// A per-application block is leak-proof (Windows `ALE_APP_ID`). Linux is
    /// `false` until the eBPF connect-verdict port ships — its MVP enforces app
    /// rules by observed destination, which is NOT leak-proof and must be
    /// surfaced as such.
    pub per_app_block_leakproof: bool,
    /// Block a user across ALL protocols, including ICMP/ping (Linux
    /// `meta skuid` on every l4proto). Windows cannot: the packet layer forces
    /// `user_sid = None`, widening a per-user block system-wide (`false`).
    pub per_user_all_protocol_scoping: bool,
    /// An application rule by path (a file, a folder, a folder with its
    /// subfolders) is carried out. Mirrors `EnforcementCapabilities::
    /// app_path_rules`; macOS waits for its backend.
    pub app_path_rules: bool,
    /// A folder rule also follows the scripts an interpreter installed
    /// elsewhere runs from the folder. Mirrors `EnforcementCapabilities::
    /// app_path_scripts`.
    pub app_path_scripts: bool,
}

impl PlatformProfile {
    /// The descriptor for the OS this binary is running on.
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::windows()
        }
        #[cfg(target_os = "linux")]
        {
            Self::linux()
        }
        #[cfg(target_os = "macos")]
        {
            Self::macos()
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            let mut profile = Self::windows();
            profile.supports.open_chrome_settings = false;
            profile
        }
    }

    /// Windows (WFP / SCM / UAC) — the fully-featured reference platform.
    pub fn windows() -> Self {
        Self {
            os: "windows",
            enforcement_backend: "wfp",
            service_model: "scm",
            elevation_model: "uac",
            hosts_file_path: windows_hosts_path(),
            supports: PlatformSupports {
                kill_switch: true,
                app_routing: true,
                dns_observe: true,
                dns_resolver: true,
                fake_ip: true,
                hosts_pin: true,
                background_service: true,
                autostart: true,
                service_stability_config: true,
                verbose_logging: true,
                local_network_exceptions: true,
                forwarded_traffic_guard: true,
                block_notices: true,
                audit_chain_restart: true,
                conn_trace_log: true,
                service_start_on_app_launch: true,
                site_notice_without_tray: true,
                open_chrome_settings: true,
                // Inversions: Windows blocks apps leak-proof (ALE_APP_ID) but
                // cannot route per-user or scope a per-user block to all
                // protocols (packet layer forces user_sid = None).
                per_user_routing: false,
                per_app_block_leakproof: true,
                per_user_all_protocol_scoping: false,
                app_path_rules: true,
                app_path_scripts: true,
            },
        }
    }

    /// Linux (nftables / systemd / polkit).
    pub fn linux() -> Self {
        Self {
            os: "linux",
            enforcement_backend: "nftables",
            service_model: "systemd",
            elevation_model: "polkit",
            hosts_file_path: unix_hosts_path(),
            supports: PlatformSupports {
                kill_switch: true,
                // The daemon routes an application by the destinations it was
                // seen using; `per_app_block_leakproof` below says what that
                // cannot hold.
                app_routing: true,
                // The daemon reads what systemd-resolved answered; where
                // resolved does not serve the machine, the log says so.
                dns_observe: true,
                dns_resolver: true,
                // The TUN port is a stub that never opens an adapter.
                fake_ip: false,
                // The rule-host resolver stands behind the hosts-file posture.
                hosts_pin: true,
                background_service: true,
                autostart: true,
                // The full stability panel is route-coordinator and
                // connection-observer settings this daemon does not have; the
                // two keys it does apply have capabilities of their own below.
                service_stability_config: false,
                // The daemon applies a verbose window live and resumes it on
                // start, whatever happens to the rest of the stored row.
                verbose_logging: true,
                // The planner honours the stored answers and the list reads
                // the same route table the exemptions come from.
                local_network_exceptions: true,
                forwarded_traffic_guard: true,
                // Fed by the drop reports our nftables rules send back.
                block_notices: true,
                // The coordinator signs with the daemon's key, and the restart
                // is authorised with it as on Windows.
                audit_chain_restart: true,
                // The observer tee writes the operational log behind the same
                // live switch as on Windows.
                conn_trace_log: true,
                // No launcher starts the systemd unit with the app.
                service_start_on_app_launch: false,
                // A system daemon has no agent in the user's session to start.
                site_notice_without_tray: false,
                open_chrome_settings: false,
                // Inversions: Linux routes per-user (ip rule uidrange) and
                // scopes per-user blocks to all protocols (meta skuid), which
                // Windows cannot — but its per-app block is NOT leak-proof
                // until the eBPF connect-verdict port lands (observed-dest MVP).
                per_user_routing: true,
                per_app_block_leakproof: false,
                per_user_all_protocol_scoping: true,
                app_path_rules: true,
                app_path_scripts: true,
            },
        }
    }

    /// macOS (pf / launchd / Authorization Services). Provisional — the
    /// Network Extension work gates several features behind Apple
    /// entitlements, so the conservative defaults mirror Linux for now.
    pub fn macos() -> Self {
        Self {
            os: "macos",
            enforcement_backend: "pf",
            service_model: "launchd",
            elevation_model: "authorization-services",
            hosts_file_path: unix_hosts_path(),
            supports: PlatformSupports {
                kill_switch: true,
                app_routing: false,
                dns_observe: false,
                dns_resolver: true,
                fake_ip: false,
                hosts_pin: true,
                background_service: true,
                autostart: true,
                service_stability_config: false,
                verbose_logging: false,
                local_network_exceptions: false,
                forwarded_traffic_guard: false,
                block_notices: false,
                audit_chain_restart: false,
                conn_trace_log: false,
                service_start_on_app_launch: false,
                site_notice_without_tray: false,
                open_chrome_settings: false,
                // Conservative until the macOS Network Extension backend is
                // verified: claim none of the inversions (an unverified
                // capability flag defaults to `false`, never a false promise).
                per_user_routing: false,
                per_app_block_leakproof: false,
                per_user_all_protocol_scoping: false,
                app_path_rules: false,
                app_path_scripts: false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    // Test assertions unwrap/expect on infallible fixtures.
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn open_chrome_settings_is_available_only_on_windows() {
        for (profile, supported) in [
            (PlatformProfile::windows(), true),
            (PlatformProfile::linux(), false),
            (PlatformProfile::macos(), false),
        ] {
            let profile = serde_json::to_value(profile).expect("serialize platform profile");
            assert_eq!(
                profile["supports"]["openChromeSettings"].as_bool(),
                Some(supported),
                "{} must report whether it can launch Chrome settings",
                profile["os"]
            );
        }
    }

    #[test]
    fn current_matches_the_compiled_target_os() {
        let p = PlatformProfile::current();
        #[cfg(target_os = "windows")]
        assert_eq!(p.os, "windows");
        #[cfg(target_os = "linux")]
        assert_eq!(p.os, "linux");
        #[cfg(target_os = "macos")]
        assert_eq!(p.os, "macos");
    }

    #[test]
    fn windows_is_fully_featured() {
        let s = PlatformProfile::windows().supports;
        assert!(s.kill_switch && s.app_routing && s.dns_observe && s.dns_resolver);
        assert!(s.fake_ip);
        assert!(s.hosts_pin && s.background_service && s.autostart);
        assert!(s.service_stability_config && s.local_network_exceptions && s.block_notices);
        assert!(s.audit_chain_restart && s.conn_trace_log && s.verbose_logging);
        assert!(s.service_start_on_app_launch);
    }

    /// Only the SCM path starts the service with the app; offering it where the
    /// service control refuses it is a choice that can never work.
    #[test]
    fn starting_the_service_with_the_app_is_offered_on_windows_only() {
        assert!(
            PlatformProfile::windows()
                .supports
                .service_start_on_app_launch
        );
        assert!(
            !PlatformProfile::linux()
                .supports
                .service_start_on_app_launch
        );
        assert!(
            !PlatformProfile::macos()
                .supports
                .service_start_on_app_launch
        );
    }

    /// Only Windows opens a TUN adapter; a checkbox elsewhere would switch on
    /// a stack that never starts.
    #[test]
    fn fake_ip_is_offered_on_windows_only() {
        assert!(PlatformProfile::windows().supports.fake_ip);
        assert!(!PlatformProfile::linux().supports.fake_ip);
        assert!(!PlatformProfile::macos().supports.fake_ip);
    }

    /// Both services carry out application rules, so the window, the tray and
    /// the terminal offer the type there; macOS has no backend for it yet.
    #[test]
    fn application_rules_are_offered_where_a_service_carries_them_out() {
        assert!(PlatformProfile::windows().supports.app_routing);
        assert!(PlatformProfile::linux().supports.app_routing);
        assert!(!PlatformProfile::linux().supports.per_app_block_leakproof);
        assert!(!PlatformProfile::macos().supports.app_routing);
    }

    /// The daemon applies a verbose window without the rest of the stability
    /// row, so the GUI may offer that one switch on Linux.
    #[test]
    fn verbose_logging_is_offered_where_the_service_applies_it() {
        assert!(PlatformProfile::linux().supports.verbose_logging);
        assert!(!PlatformProfile::macos().supports.verbose_logging);
    }

    /// Service-backed features the Linux daemon does not carry out. A `true`
    /// here would put the GUI back to asking for an operation it refuses.
    #[test]
    fn unimplemented_service_features_are_false_off_windows() {
        for supports in [
            PlatformProfile::linux().supports,
            PlatformProfile::macos().supports,
        ] {
            assert!(!supports.service_stability_config);
        }
        assert!(!PlatformProfile::macos().supports.local_network_exceptions);
        assert!(!PlatformProfile::macos().supports.block_notices);
        assert!(!PlatformProfile::macos().supports.audit_chain_restart);
    }

    /// The Linux daemon reads its own drops back, so notices have a source.
    #[test]
    fn block_notices_are_offered_where_drops_are_observed() {
        assert!(PlatformProfile::linux().supports.block_notices);
    }

    /// Both services hold the signing key the restart is authorised with.
    #[test]
    fn the_audit_chain_restart_is_offered_where_the_key_is_wired() {
        assert!(PlatformProfile::linux().supports.audit_chain_restart);
    }

    /// The Linux daemon learns rule-host addresses from systemd-resolved, so
    /// the window may name that method; macOS has no observer yet.
    #[test]
    fn dns_observation_is_offered_where_the_daemon_watches_the_resolver() {
        assert!(PlatformProfile::linux().supports.dns_observe);
        assert!(!PlatformProfile::macos().supports.dns_observe);
    }

    /// Linux writes the connection trace to the service log; macOS has no
    /// observer yet, so the GUI must not offer a switch that writes nothing.
    #[test]
    fn conn_trace_log_is_offered_where_the_service_writes_it() {
        assert!(PlatformProfile::linux().supports.conn_trace_log);
        assert!(!PlatformProfile::macos().supports.conn_trace_log);
    }

    #[test]
    fn serialises_to_camel_case_for_the_qml_context() {
        let v = serde_json::to_value(PlatformProfile::windows()).expect("serialise");
        assert_eq!(v["os"], "windows");
        assert_eq!(v["enforcementBackend"], "wfp");
        assert_eq!(v["serviceModel"], "scm");
        assert_eq!(v["elevationModel"], "uac");
        // Hosts path reaches QML under a camelCase key. The `SystemRoot`
        // prefix varies (case, drive), so assert the suffix.
        assert!(v["hostsFilePath"]
            .as_str()
            .expect("hostsFilePath is a string")
            .ends_with(r"\System32\drivers\etc\hosts"));
        assert_eq!(v["supports"]["killSwitch"], true);
        assert_eq!(v["supports"]["appRouting"], true);
        assert_eq!(v["supports"]["dnsResolver"], true);
        assert_eq!(v["supports"]["fakeIp"], true);
        assert_eq!(v["supports"]["serviceStabilityConfig"], true);
        assert_eq!(v["supports"]["localNetworkExceptions"], true);
        assert_eq!(v["supports"]["blockNotices"], true);
        assert_eq!(v["supports"]["auditChainRestart"], true);
        assert_eq!(v["supports"]["connTraceLog"], true);
        assert_eq!(v["supports"]["serviceStartOnAppLaunch"], true);
        // Inversion flags reach QML under camelCase keys too.
        assert_eq!(v["supports"]["perAppBlockLeakproof"], true);
        assert_eq!(v["supports"]["perUserRouting"], false);
        assert_eq!(v["supports"]["perUserAllProtocolScoping"], false);
    }

    #[test]
    fn hosts_content_classifier_ignores_comments_and_counts_any_mapping() {
        // Stock Windows hosts (comments only) → false.
        let stock = "# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# 127.0.0.1  localhost\n\n";
        assert!(!hosts_content_has_entries(stock));
        // A real mapping counts, even to loopback (ad-block style — exactly
        // what the hosts-bypass setting exists for).
        assert!(hosts_content_has_entries("127.0.0.1 ads.example.com\n"));
        assert!(hosts_content_has_entries("0.0.0.0 tracker.example\n"));
        assert!(hosts_content_has_entries(
            "203.0.113.138 example.com # pinned\n"
        ));
        assert!(hosts_content_has_entries("::1 ipv6.local\n"));
        // An IP with no hostname, or junk, is not an entry.
        assert!(!hosts_content_has_entries(
            "127.0.0.1\nnot-an-ip host\n# c\n"
        ));
    }

    #[test]
    fn capability_inversions_flip_between_windows_and_linux() {
        let w = PlatformProfile::windows().supports;
        let l = PlatformProfile::linux().supports;
        // Genuine inversions: each capability is present on exactly one OS.
        assert!(w.per_app_block_leakproof && !l.per_app_block_leakproof);
        assert!(!w.per_user_routing && l.per_user_routing);
        assert!(!w.per_user_all_protocol_scoping && l.per_user_all_protocol_scoping);
    }

    #[test]
    fn macos_claims_no_unverified_inversions() {
        let m = PlatformProfile::macos().supports;
        assert!(!m.per_user_routing);
        assert!(!m.per_app_block_leakproof);
        assert!(!m.per_user_all_protocol_scoping);
    }
}
