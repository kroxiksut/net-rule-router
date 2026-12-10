//! Unit tests for [`super::PerSidApplyOrchestrator`], kept out of the file one
//! reads to understand the orchestrator.

use super::*;
use std::net::{IpAddr, Ipv4Addr};

// a leak-guard-ARMED SID whose secondary is unresolved (the `None`
// fail-closed branch = VPN down) also gets the built-in VPN-client exemption
// permits so a VPN can bootstrap through the block. Fixtures built with
// `snap_full` (secondary bound + leak protection on) hit that path.
//
// those exemptions are now the built-in globs RESOLVED
// to on-disk exe paths via the orchestrator's `AppPathResolver`. These fixtures
// wire no resolver, so the default `NoopAppPathResolver` resolves every built-in
// glob to nothing → ZERO exempt permits. Hence EXEMPT = 0 here. The resolution
// path (a real path yields a real permit, a glob never leaks) has dedicated
// coverage in `builtin_vpn_globs_resolve_to_paths_no_glob_in_fail_closed_set`.
const EXEMPT: usize = 0;

use nrr_domain::canonical::{
    CanonicalAddressMatch, CanonicalRule, CanonicalRuleBook, CanonicalRuleSet,
};
use nrr_domain::RuleId;
use nrr_platform_api::types::{WfpAction, WfpLayerKey};
use nrr_platform_api::windows_api::{MockWindowsApi, WindowsApiPort};

use crate::fqdn_cache_lookup::MockFqdnCacheLookup;

/// Trivial scripted `RoutePolicySource` for tests.
#[derive(Default)]
struct ScriptedSource {
    per_sid: Mutex<HashMap<String, PerSidPolicySnapshot>>,
    unreadable: Mutex<Vec<String>>,
}
impl ScriptedSource {
    fn set(&self, sid: &str, snap: PerSidPolicySnapshot) {
        self.per_sid.lock().unwrap().insert(sid.to_string(), snap);
    }
    /// The store fails to answer for `sid` from now on.
    fn fail_reads_of(&self, sid: &str) {
        self.unreadable.lock().unwrap().push(sid.to_string());
    }
}
impl RoutePolicySource for ScriptedSource {
    fn load_for_sid(&self, sid: &str) -> Option<PerSidPolicySnapshot> {
        if self.read_failure_for(sid).is_some() {
            return None;
        }
        self.per_sid.lock().unwrap().get(sid).cloned()
    }

    fn read_failure_for(&self, sid: &str) -> Option<String> {
        self.unreadable
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == sid)
            .then(|| "disk I/O error".to_owned())
    }
}

/// Scripted `RulesProvider` for tests. Holds an `Option` so tests
/// can flip between "no active rules" and "rules X". `set_*`
/// helpers below construct test rule books that produce the
/// filter counts each test asserts on.
#[derive(Default)]
struct ScriptedRules {
    snapshot: Mutex<Option<ActiveRulesSnapshot>>,
    source: Mutex<Option<(BookSource, u64)>>,
    /// Set: the stored book exists but does not read.
    unreadable: Mutex<Option<String>>,
}
impl ScriptedRules {
    fn set(&self, snap: ActiveRulesSnapshot) {
        *self.snapshot.lock().unwrap() = Some(snap);
    }
    fn clear(&self) {
        *self.snapshot.lock().unwrap() = None;
    }
    fn fail_reads(&self, reason: &str) {
        *self.unreadable.lock().unwrap() = Some(reason.to_owned());
    }
}
impl RulesProvider for ScriptedRules {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        self.snapshot.lock().unwrap().clone()
    }

    fn rules_read_for(&self, principal: &str) -> RulesRead {
        if let Some(reason) = self.unreadable.lock().unwrap().clone() {
            return RulesRead::Unreadable(reason);
        }
        match self.active_rules_for(principal) {
            Some(snapshot) => RulesRead::Rules(snapshot),
            None => RulesRead::NoPolicy,
        }
    }

    fn rules_read_with_source_for(&self, principal: &str) -> RulesRead<SourcedRulesSnapshot> {
        match self.rules_read_for(principal) {
            RulesRead::Rules(snapshot) => {
                let (source, decode_generation) = self
                    .source
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or((BookSource::Untracked, 0));
                RulesRead::Rules(SourcedRulesSnapshot {
                    snapshot,
                    source,
                    decode_generation,
                })
            }
            RulesRead::NoPolicy => RulesRead::NoPolicy,
            RulesRead::Unreadable(reason) => RulesRead::Unreadable(reason),
        }
    }
}

/// Build a rule book with `n` ExactIp rules in the primary set
/// and 0 in the secondary set. Each rule pins a distinct IPv4 so
/// the codegen emits exactly `n` filters per SID under `PreferPrimary`
/// mode.
fn rules_with_n_primary_ips(n: u8) -> ActiveRulesSnapshot {
    let primary: Vec<CanonicalRule> = (0..n)
        .map(|i| CanonicalRule {
            id: RuleId(format!("r-{i}")),
            enabled: true,
            address_match: Some(CanonicalAddressMatch::ExactIp(IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, i,
            )))),
            app_match: None,
            comment: String::new(),
            action: nrr_domain::RuleAction::Route,
            origin: None,
        })
        .collect();
    ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(primary),
            secondary: CanonicalRuleSet::default(),
        },
    }
}

fn snap_full(primary: &str, secondary: &str) -> PerSidPolicySnapshot {
    PerSidPolicySnapshot {
        primary: Some(PerSidBinding {
            stable_id: primary.into(),
            display_name: String::new(),
            user_confirmed: true,
            known_stable_ids: Vec::new(),
        }),
        secondary: Some(PerSidBinding {
            stable_id: secondary.into(),
            display_name: String::new(),
            user_confirmed: true,
            known_stable_ids: Vec::new(),
        }),
        mode: PerSidBehaviorMode::PreferPrimary,
        // These fixtures drive the armed leak-guard path; "routed sites" is the
        // per-destination posture the bulk of the tests were written for.
        leak_protection: nrr_domain::LeakProtection::Sites,
        kill_switch_protocols: 0x7F,
        allow_dns_over_primary: false,
        shared_ip_policy: nrr_domain::shared_ip::SharedIpPolicy::default(),
        kill_switch_strict_shared_ips: true,
        link_provider_exe_paths: Vec::new(),
        doh_lockdown_enabled: false,
        doh_lockdown_scope: nrr_storage::doh_lockdown::DohLockdownScope::default(),
        doh_lockdown_auto: false,
        doh_resolver_ips: Vec::new(),
        auto_rules_mode: nrr_storage::auto_rules::AutoRulesMode::default(),
        primary_probe_auto: false,
        primary_probe_timeout_ms: 1500,
        primary_probe_max_targets: 8,
        primary_probe_repeat_secs: 300,
        local_networks_auto_accept: false,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        guard_forwarded_traffic: true,
    }
}

fn snap_primary_only(primary: &str) -> PerSidPolicySnapshot {
    PerSidPolicySnapshot {
        primary: Some(PerSidBinding {
            stable_id: primary.into(),
            display_name: String::new(),
            user_confirmed: false,
            known_stable_ids: Vec::new(),
        }),
        secondary: None,
        mode: PerSidBehaviorMode::PreferPrimary,
        leak_protection: nrr_domain::LeakProtection::Sites,
        kill_switch_protocols: 0x7F,
        allow_dns_over_primary: false,
        shared_ip_policy: nrr_domain::shared_ip::SharedIpPolicy::default(),
        kill_switch_strict_shared_ips: true,
        link_provider_exe_paths: Vec::new(),
        doh_lockdown_enabled: false,
        doh_lockdown_scope: nrr_storage::doh_lockdown::DohLockdownScope::default(),
        doh_lockdown_auto: false,
        doh_resolver_ips: Vec::new(),
        auto_rules_mode: nrr_storage::auto_rules::AutoRulesMode::default(),
        primary_probe_auto: false,
        primary_probe_timeout_ms: 1500,
        primary_probe_max_targets: 8,
        primary_probe_repeat_secs: 300,
        local_networks_auto_accept: false,
        zone_priority_over_ip: false,
        app_rules_take_all_addresses: false,
        guard_forwarded_traffic: true,
    }
}

/// Audit collector for tests. Records every `emit` call.
#[derive(Default)]
struct CollectAudit {
    records: Mutex<Vec<PerSidApplyAuditRecord>>,
}
impl CollectAudit {
    fn snapshot(&self) -> Vec<PerSidApplyAuditRecord> {
        self.records.lock().unwrap().clone()
    }
}
impl PerSidApplyAudit for CollectAudit {
    fn emit(&self, record: PerSidApplyAuditRecord) {
        self.records.lock().unwrap().push(record);
    }
}

/// Shared fixture: orchestrator wired with the scripted
/// policy/rules sources and an empty FQDN cache. By default the
/// rules snapshot is seeded with **two** ExactIp rules so
/// `install_for_sid` produces 2 filters per SID — letting most lifecycle
/// tests keep their `len() == 2` assertions. Tests that need a
/// different filter count call `rules.set(rules_with_n_primary_ips(n))`
/// themselves.
#[allow(clippy::type_complexity)]
fn fixture() -> (
    Arc<MockWindowsApi>,
    Arc<PerSidApplyOrchestrator>,
    Arc<ScriptedSource>,
    Arc<ScriptedRules>,
    Arc<CollectAudit>,
) {
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    let rules = Arc::new(ScriptedRules::default());
    rules.set(rules_with_n_primary_ips(2));
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
    let audit = Arc::new(CollectAudit::default());
    let orch = Arc::new(PerSidApplyOrchestrator::new(
        session,
        Arc::clone(&source) as Arc<dyn RoutePolicySource>,
        Arc::clone(&rules) as Arc<dyn RulesProvider>,
        cache,
        Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
    ));
    (api, orch, source, rules, audit)
}

/// Build a rule book with a single `Application` rule whose pattern is
/// `app_name` and no address match. Under the default
/// `NoopAppPathResolver` the exe resolves to nothing, so the codegen
/// records an `AppUnresolved` diagnostic.
fn rules_with_one_app(app_name: &str) -> ActiveRulesSnapshot {
    let rule = CanonicalRule {
        id: RuleId("app-1".into()),
        enabled: true,
        address_match: None,
        app_match: Some(nrr_domain::canonical::CanonicalAppMatch {
            pattern: nrr_domain::canonical::CanonicalAppPattern::Exact(app_name.to_string()),
            include_child_processes: false,
            override_requested: false,
        }),
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    };
    ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![rule]),
            secondary: CanonicalRuleSet::default(),
        },
    }
}

// ── Fixtures shared by more than one theme ───────────────────────────────
//
// A fixture two themes call belongs to neither of them.

const KS_LUID: u64 = 0xABCD_0000_0000_0001;

/// Orchestrator wired with a scripted kill-switch resolver carrying
/// just a LUID (no exemptions), so the per-destination kill-switch path can
/// be exercised deterministically.
#[allow(clippy::type_complexity)]
fn fixture_with_luid(
    luid: Option<u64>,
) -> (
    Arc<MockWindowsApi>,
    Arc<PerSidApplyOrchestrator>,
    Arc<ScriptedSource>,
    Arc<ScriptedRules>,
) {
    fixture_with_resolution(luid.map(|l| KillSwitchResolution {
        secondary_luid: l,
        ..Default::default()
    }))
}

/// Orchestrator wired with a scripted kill-switch resolution (full
/// control over LUID + exemptions for the blanket postures).
#[allow(clippy::type_complexity)]
fn fixture_with_resolution(
    resolution: Option<KillSwitchResolution>,
) -> (
    Arc<MockWindowsApi>,
    Arc<PerSidApplyOrchestrator>,
    Arc<ScriptedSource>,
    Arc<ScriptedRules>,
) {
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    let rules = Arc::new(ScriptedRules::default());
    let cache: Arc<dyn FqdnCacheLookup> = Arc::new(MockFqdnCacheLookup::new());
    let audit = Arc::new(CollectAudit::default());
    let orch = Arc::new(
        PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&source) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            cache,
            Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
        )
        .with_kill_switch_resolver(Arc::new(move |_, _| resolution.clone())),
    );
    (api, orch, source, rules)
}

/// Same as [`fixture_with_luid`], but with a cache that resolves `host` to
/// both families and a machine whose links can carry IPv6.
#[allow(clippy::type_complexity)]
fn fixture_with_ipv6(
    luid: Option<u64>,
    host: &str,
    addrs: Vec<std::net::IpAddr>,
) -> (
    Arc<MockWindowsApi>,
    Arc<PerSidApplyOrchestrator>,
    Arc<ScriptedSource>,
    Arc<ScriptedRules>,
) {
    let api = Arc::new(MockWindowsApi::new());
    let session = Arc::new(WfpSession::open(Arc::clone(&api) as Arc<dyn WindowsApiPort>).unwrap());
    let source = Arc::new(ScriptedSource::default());
    let rules = Arc::new(ScriptedRules::default());
    let mock_cache = Arc::new(MockFqdnCacheLookup::new());
    mock_cache.set_addresses(host, addrs);
    let cache: Arc<dyn FqdnCacheLookup> = mock_cache;
    let audit = Arc::new(CollectAudit::default());
    let resolution = luid.map(|l| KillSwitchResolution {
        secondary_luid: l,
        ..Default::default()
    });
    let orch = Arc::new(
        PerSidApplyOrchestrator::new(
            session,
            Arc::clone(&source) as Arc<dyn RoutePolicySource>,
            Arc::clone(&rules) as Arc<dyn RulesProvider>,
            cache,
            Arc::clone(&audit) as Arc<dyn PerSidApplyAudit>,
        )
        .with_kill_switch_resolver(Arc::new(move |_, _| resolution.clone()))
        // The tunnel carries IPv6: policy may name and steer the family.
        .with_ipv6_guard_resolver(Arc::new(|_, _| {
            crate::enforcement_planner::Ipv6Guard::FiltersAndRoutes
        })),
    );
    (api, orch, source, rules)
}

/// One secondary FQDN rule — the only shape that can bring an IPv6 address
/// under a rule, since a rule literal is still IPv4.
fn rules_with_secondary_host(host: &str) -> ActiveRulesSnapshot {
    ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::default(),
            secondary: CanonicalRuleSet::from_rules(vec![CanonicalRule {
                id: RuleId("r-sec".into()),
                enabled: true,
                address_match: Some(CanonicalAddressMatch::ExactFqdn(host.into())),
                app_match: None,
                comment: String::new(),
                action: nrr_domain::RuleAction::Route,
                origin: None,
            }]),
        },
    }
}

/// One secondary ExactIp rule → exactly one secondary destination
/// for the kill-switch to protect.
/// A primary-route ExactIp rule (test helper).
fn primary_ip_rule(id: &str, ip: Ipv4Addr) -> CanonicalRule {
    CanonicalRule {
        id: RuleId(id.into()),
        enabled: true,
        address_match: Some(CanonicalAddressMatch::ExactIp(IpAddr::V4(ip))),
        app_match: None,
        comment: String::new(),
        action: nrr_domain::RuleAction::Route,
        origin: None,
    }
}

fn rules_with_secondary_ip(ip: Ipv4Addr) -> ActiveRulesSnapshot {
    ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::default(),
            secondary: CanonicalRuleSet::from_rules(vec![CanonicalRule {
                id: RuleId("r-sec".into()),
                enabled: true,
                address_match: Some(CanonicalAddressMatch::ExactIp(IpAddr::V4(ip))),
                app_match: None,
                comment: String::new(),
                action: nrr_domain::RuleAction::Route,
                origin: None,
            }]),
        },
    }
}

fn snap_block(primary: &str, secondary: &str) -> PerSidPolicySnapshot {
    snap_full(primary, secondary)
}

/// The additional connection as the default route, protecting everything.
fn snap_block_mode_b(primary: &str, secondary: &str) -> PerSidPolicySnapshot {
    snap_with(
        primary,
        secondary,
        PerSidBehaviorMode::PreferSecondaryWhenAvailable,
        nrr_domain::LeakProtection::Everything,
    )
}

/// One cell of the (default route × leak protection) table.
fn snap_with(
    primary: &str,
    secondary: &str,
    mode: PerSidBehaviorMode,
    leak_protection: nrr_domain::LeakProtection,
) -> PerSidPolicySnapshot {
    PerSidPolicySnapshot {
        mode,
        leak_protection,
        ..snap_block(primary, secondary)
    }
}

fn full_ks_resolution() -> KillSwitchResolution {
    KillSwitchResolution {
        secondary_luid: KS_LUID,
        bootstrap_server_ips: vec![Ipv4Addr::new(203, 0, 113, 7)],
        bootstrap_server_ips_v6: Vec::new(),
        local_subnets: vec![(Ipv4Addr::new(192, 168, 1, 0), 24)],
        local_subnets_v6: Vec::new(),
        foreign_tunnel_luids: Vec::new(),
        foreign_tunnel_networks: Vec::new(),
    }
}

/// `is_destination_block` over an ENUMERATED filter (what the mock engine
/// hands back) rather than a spec. Same predicate, different type.
fn record_is_destination_block(f: &nrr_platform_api::types::WfpFilterRecord) -> bool {
    f.action == WfpAction::Block
        && ((f.remote_ip.is_some() || !f.remote_ip_set.is_empty())
            || f.remote_subnet.is_some()
            || f.remote_subnet_v6.is_some())
}

/// `is_app_only_block` over an ENUMERATED filter.
fn record_is_app_only_block(f: &nrr_platform_api::types::WfpFilterRecord) -> bool {
    f.action == WfpAction::Block
        && f.app_pattern.is_some()
        && (f.remote_ip.is_none() && f.remote_ip_set.is_empty())
        && f.remote_subnet.is_none()
        && f.remote_subnet_v6.is_none()
}

/// Two secondary `ExactIp` rules, so a coverage reconcile can grow the
/// destination pin set from one address to two.
fn rules_with_secondary_ips(ips: &[Ipv4Addr]) -> ActiveRulesSnapshot {
    let rules: Vec<CanonicalRule> = ips
        .iter()
        .enumerate()
        .map(|(i, ip)| CanonicalRule {
            id: RuleId(format!("r-sec-{i}")),
            enabled: true,
            address_match: Some(CanonicalAddressMatch::ExactIp(IpAddr::V4(*ip))),
            app_match: None,
            comment: String::new(),
            action: nrr_domain::RuleAction::Route,
            origin: None,
        })
        .collect();
    ActiveRulesSnapshot {
        rule_book: CanonicalRuleBook {
            primary: CanonicalRuleSet::default(),
            secondary: CanonicalRuleSet::from_rules(rules),
        },
    }
}

/// The mode the suggestion engine plans offers under is the user's own stored
/// one; a user who never bound a link reads as prefer-main.
#[test]
fn the_mode_a_reader_gets_is_the_users_own() {
    let source = ScriptedSource::default();
    let mut secondary_first = snap_full("p", "s");
    secondary_first.mode = PerSidBehaviorMode::PreferSecondaryWhenAvailable;
    source.set("S-1-5-21-a", secondary_first);
    source.set("S-1-5-21-b", snap_full("p", "s"));
    assert_eq!(
        behavior_mode_of(&source, "S-1-5-21-a"),
        RouteBehaviorMode::PreferSecondaryWhenAvailable
    );
    assert_eq!(
        behavior_mode_of(&source, "S-1-5-21-b"),
        RouteBehaviorMode::PreferPrimary
    );
    assert_eq!(
        behavior_mode_of(&source, "S-1-5-21-none"),
        RouteBehaviorMode::PreferPrimary
    );
}

mod apply;
mod audit;
mod blocking_scope;
mod cleanup;
mod deny_without_policy;
mod app_observation_scope;
mod foreign_tunnel;
mod kill_switch;
mod machine_reading;
mod membership;
mod network_holds;
mod preview;
mod route_before_block;
mod rpc_recovery;
mod service_accounts;
mod vpn_exempt;
mod vpn_handshake;
