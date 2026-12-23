//! Domain shapes the orchestrator reads (policy snapshot, active rules) and
//! writes (audit records), plus the orchestrator's own error type.

use super::*;

/// Snapshot of a single user's routing policy as the orchestrator
/// consumes it. Mirrors the wire `RoutePolicyDto` minus the
/// `BindingSource` field (orchestrator does not care how the row got
/// into the DB).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerSidPolicySnapshot {
    pub primary: Option<PerSidBinding>,
    pub secondary: Option<PerSidBinding>,
    pub mode: PerSidBehaviorMode,
    /// The user's leak-protection choice. With [`Self::mode`] and the tunnel's
    /// state it decides the posture, through `nrr_domain::protection_posture`.
    pub leak_protection: nrr_domain::LeakProtection,
    /// which IP protocols the emergency block cuts, as the
    /// v16 bitmask (decoded via
    /// [`crate::killswitch_codegen::KillSwitchProtocols::from_bits`]). All =
    /// 127 (default). Only consulted while leak protection is on.
    pub kill_switch_protocols: u16,
    /// OPT-IN "allow name resolution over the primary link while
    /// the block-all is engaged". `false` (default) = strict (blocks DNS
    /// too); `true` = add a port-scoped DNS permit so zones keep resolving. Only
    /// consulted in the block-all path.
    pub allow_dns_over_primary: bool,
    /// how a SHARED secondary IP is treated. Drives the
    /// secondary-IP denylist fed to the route/WFP codegen. Default
    /// [`SharedIpPolicy::MajorityOfIp`].
    pub shared_ip_policy: nrr_domain::shared_ip::SharedIpPolicy,
    /// kill-switch shared-IP strictness. `false`
    /// (default, "smart"): IPs the shared-IP census has seen on direct
    /// (non-rule) hosts are EXCLUDED from the kill-switch per-IP pin/block set
    /// — blocking a secondary-routed CDN address must not cut an innocent
    /// co-tenant site (e.g. ai-site/video-site share CDN front-end IPs with
    /// www.search.example; strict pinning killed search.example in every browser).
    /// `true` ("strict"): pin every shared IP regardless of co-tenancy. Routing
    /// (`/32` while the secondary is up) stays governed by `shared_ip_policy`.
    pub kill_switch_strict_shared_ips: bool,
    /// exe paths of the secondary binding's **link-provider
    /// apps** (the VPN client et al. the user confirmed via onboarding —
    /// `route_link_provider_apps` per-SID table). Folded into the kill-switch
    /// `APP_EXEMPT_BASE` permits alongside the built-in `*vpn*` glob
    /// resolutions and the user's primary-app rules, so the app that
    /// establishes the link can always (re)connect under any fail-closed
    /// posture (the C4 self-blocking class). Empty when none configured.
    pub link_provider_exe_paths: Vec<String>,
    /// MASTER DoH/DoT lockdown toggle for this SID.
    /// `false` (default) = off. When on, browser DoH/DoT to the resolver set is
    /// blocked so the observer sees plaintext DNS again.
    pub doh_lockdown_enabled: bool,
    /// when the lockdown applies:
    /// [`DohLockdownScope::LeakProtectionOnly`] (only while leak protection is
    /// on) or [`DohLockdownScope::Always`].
    pub doh_lockdown_scope: nrr_storage::doh_lockdown::DohLockdownScope,
    /// The lockdown decides itself from the rule book (see
    /// [`crate::doh_lockdown_policy`]); the two fields above then say nothing.
    pub doh_lockdown_auto: bool,
    /// The ALREADY-RESOLVED resolver addresses to block, both families
    /// (literal entries as-is + host entries through the FQDN cache), resolved
    /// by the composition root so the orchestrator stays mechanism-free. Empty
    /// when the lockdown is off or nothing resolved.
    pub doh_resolver_ips: Vec<std::net::IpAddr>,
    ///  — what the service may do with the companion domains it
    /// discovers for a routed site (the CDN/media hosts its rules do not
    /// cover). [`AutoRulesMode::Suggest`] (the default) collects findings and
    /// offers them; nothing is applied without confirmation. Carried on the
    /// snapshot so the discovery pass can read one user's stance without a
    /// second store; the enforcement path does NOT consult it yet.
    pub auto_rules_mode: nrr_storage::auto_rules::AutoRulesMode,
    /// May the service check "does this answer on the main link?" unasked, and
    /// what may one such pass cost. Read here so the probe runner reads one
    /// per-SID source like everything else.
    pub primary_probe_auto: bool,
    pub primary_probe_timeout_ms: u32,
    pub primary_probe_max_targets: u32,
    pub primary_probe_repeat_secs: u32,
    /// Answer for a newly discovered local network without asking. Off by
    /// default; it suppresses the question, never the record.
    pub local_networks_auto_accept: bool,
    /// Evaluate a zone rule ahead of an exact-address rule. Off by default —
    /// the rule model's stated default is that an exact address wins. Read by
    /// the address-ownership arbiter, which is where the two can actually
    /// contest one address.
    pub zone_priority_over_ip: bool,
    /// An application rule takes every address its program uses, even one the
    /// other link's address rules name. Off by default. Read by the
    /// address-ownership arbiter and the per-app kill-switch.
    pub app_rules_take_all_addresses: bool,
    /// Traffic the machine forwards (WSL, Docker Desktop) gets this user's
    /// leak guard while the tunnel is down. Off only when the user chose to
    /// leave it unprotected.
    pub guard_forwarded_traffic: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerSidBinding {
    pub stable_id: String,
    /// User-facing adapter name stored with the binding (e.g.
    /// "examplevpn VPN OpenVPN Adapter"). Used by the route coordinator to
    /// suggest an adapter when the selected Secondary id is unavailable.
    pub display_name: String,
    pub user_confirmed: bool,
    /// every stable adapter id this binding has been matched
    /// to (current `stable_id` + historical GUIDs the auto-heal folded in). The
    /// coordinator may use these for Primary, but does not trust historical
    /// ids as proof that another live adapter is the selected Secondary.
    pub known_stable_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerSidBehaviorMode {
    PreferPrimary,
    PreferSecondaryWhenAvailable,
}

/// Trait the orchestrator uses to read per-SID policy snapshots.
/// Production impl wraps `nrr_storage::RouteBindingsRepository`; tests
/// inject a scripted [`HashMap`].
pub trait RoutePolicySource: Send + Sync {
    fn load_for_sid(&self, sid: &str) -> Option<PerSidPolicySnapshot>;

    /// Why the last [`Self::load_for_sid`] of `sid` found nothing, when the
    /// store could not be read: that is not "no policy", and only the latter
    /// may remove what is installed. Fixtures never fail to read.
    fn read_failure_for(&self, _sid: &str) -> Option<String> {
        None
    }
}

/// Snapshot of the currently-active rules revision. Fed into the WFP
/// codegen on every install / recompile pass; the behaviour mode comes
/// from the per-user policy, not from here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveRulesSnapshot {
    pub rule_book: CanonicalRuleBook,
}

/// Trait the orchestrator uses to read the currently-active rules
/// revision. Production impl wraps `nrr_storage::RevisionsRepository`
/// and the latest `revisions.content_json` decoded via
/// `nrr_domain::rules_json_codec::decode`. Tests inject a scripted
/// snapshot.
///
/// `None` means "no active revision" — orchestrator installs no
/// rule-driven filters for that SID and records `Applied` with
/// `filter_count = 0`; without rules the orchestrator is pass-through.
/// What a rules read found. A book that could not be read is not an empty
/// one: nothing is removed on its account.
#[derive(Clone, Debug)]
pub enum RulesRead<T = ActiveRulesSnapshot> {
    Rules(T),
    /// The principal has no book, and no baseline to read through to.
    NoPolicy,
    /// The book exists but could not be read or decoded; the reason is for
    /// the log and the health card.
    Unreadable(String),
}

/// Identity of the book actually read, not proof that packets were enforced.
/// Generations are process-local input epochs, never persistent attestations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BookSource {
    #[default]
    Untracked,
    /// No stored or applying book; settings may still produce protection.
    NoPolicy,
    Applying {
        owner: String,
        generation: u64,
        activation: Option<ActivationBookIdentity>,
    },
    Stored {
        owner: String,
        revision_id: String,
        content_hash: String,
        include_subdomains: bool,
        verify_generation: u64,
        any_zone_generation: u64,
        override_generation: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationBookIdentity {
    pub revision_id: nrr_domain::revision::RevisionId,
    pub attempt_id: String,
}

#[derive(Clone, Debug)]
pub struct SourcedRulesSnapshot {
    pub snapshot: ActiveRulesSnapshot,
    pub source: BookSource,
    /// Stable across cache hits, changes on a real decode (including expiry).
    pub decode_generation: u64,
}

pub trait RulesProvider: Send + Sync {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot>;

    /// Whether `principal` reads the administrator's baseline rather than a
    /// book of their own; where the packet layer carries the user (Linux), a
    /// baseline Block holds there too. Fixtures default to the baseline.
    fn rules_are_baseline_for(&self, _principal: &str) -> bool {
        true
    }

    /// the active rules for one `principal` (Windows SID).
    /// The default implementation ignores the principal and returns the
    /// global/baseline rules via [`Self::active_rules`], which keeps
    /// scripted/no-op test providers working unchanged. The production
    /// provider overrides this to read the principal's own active revision
    /// with read-through to the baseline (lazy divergence).
    fn active_rules_for(&self, _principal: &str) -> Option<ActiveRulesSnapshot> {
        self.active_rules()
    }

    /// [`Self::active_rules_for`] that tells "no policy" from "could not
    /// read". Only the first may remove enforcement; the second keeps the
    /// last applied set in force. Fixtures never fail to read.
    fn rules_read_for(&self, principal: &str) -> RulesRead {
        match self.active_rules_for(principal) {
            Some(snapshot) => RulesRead::Rules(snapshot),
            None => RulesRead::NoPolicy,
        }
    }

    /// Book and origin from ONE read. Adapters without identity stay untracked;
    /// querying the active revision separately could label an old book as new.
    fn rules_read_with_source_for(&self, principal: &str) -> RulesRead<SourcedRulesSnapshot> {
        match self.rules_read_for(principal) {
            RulesRead::Rules(snapshot) => RulesRead::Rules(SourcedRulesSnapshot {
                snapshot,
                source: BookSource::Untracked,
                decode_generation: 0,
            }),
            RulesRead::NoPolicy => RulesRead::NoPolicy,
            RulesRead::Unreadable(reason) => RulesRead::Unreadable(reason),
        }
    }

    /// The principal's rules exactly as stored, for a caller that writes them
    /// back. [`Self::active_rules_for`] may widen the book for enforcement, and
    /// writing that back would store rules the user never wrote.
    fn stored_rules_for(&self, principal: &str) -> Option<ActiveRulesSnapshot> {
        self.active_rules_for(principal)
    }

    /// Read the stored book and its content revision together for a reviewed
    /// edit. An unavailable source is an error, never an empty rule set.
    fn stored_book_for_review(&self, _principal: &str) -> Result<(Option<String>, String), String> {
        Err("stored rules review is unavailable".to_owned())
    }

    /// A name for the book [`Self::stored_rules_for`] returns, read without
    /// decoding it: an unchanged name is an unchanged book. `None` when the
    /// provider cannot name it; the caller then re-reads on its own clock.
    fn stored_revision_for(&self, _principal: &str) -> Option<String> {
        None
    }

    /// The `base-revision` a write built from [`Self::stored_rules_for`] names
    /// (see `production_rules_provider::base_revision_of`). Read before the
    /// book, so a change in between makes the write refused, never lost.
    /// `None` when the provider cannot name it: the write then counts as built
    /// on no rules and is refused over any.
    fn base_revision_for(&self, _principal: &str) -> Option<String> {
        None
    }

    /// The enabled rules [`Self::active_rules_for`] kept out of enforcement
    /// because they deny a protected program or folder or send one over the
    /// additional route, for the Overlaps screen. Fixtures withhold nothing.
    fn withheld_rules_for(
        &self,
        _principal: &str,
    ) -> Vec<nrr_domain::protected_places::ProtectedRule> {
        Vec::new()
    }
}

/// No-op rules provider — always returns `None`. Useful in test
/// fixtures that exercise the install/remove lifecycle without
/// caring about rules.
#[derive(Default)]
pub struct NoopRulesProvider;

impl RulesProvider for NoopRulesProvider {
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        None
    }
}

/// One audited transition in the per-SID apply lifecycle. The caller
/// surfaces these to the audit subsystem; the orchestrator itself does
/// not know about NDJSON or hash chains — it just emits records into a
/// [`PerSidApplyAudit`] sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerSidApplyAuditRecord {
    pub sid: String,
    pub kind: PerSidApplyAuditKind,
    pub filter_count: u32,
    /// Free-form English message for audit consumption — usually the
    /// `OrchestratorError::Display` output on failure paths or a small
    /// fixed slug on success.
    pub message: String,
}

/// Lifecycle event class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerSidApplyAuditKind {
    /// SID's filter set was newly installed (entered the active set
    /// for the first time, or after a previous `Withdrawn`).
    Applied,
    /// SID was already known and its filter set was replaced
    /// (`recompile_for_sid`, typically driven by `RoutePolicyUpdate`).
    Updated,
    /// SID's filter set was removed (the SID exited the active set).
    Withdrawn,
    /// Install / update / withdraw failed at the WFP layer. The
    /// orchestrator's in-memory state may be inconsistent with the
    /// kernel; production wiring flips `HealthComponent::Apply` to
    /// `Blocking` on this kind.
    Failed,
}

impl PerSidApplyAuditKind {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Applied => "per-sid-policy-applied",
            Self::Updated => "per-sid-policy-updated",
            Self::Withdrawn => "per-sid-policy-withdrawn",
            Self::Failed => "per-sid-policy-failed",
        }
    }
}

/// Sink the orchestrator hands every transition to. Production wiring
/// adapts this to `nrr-diagnostics::AuditWriter`; tests use an
/// in-memory `Vec<PerSidApplyAuditRecord>` collector.
pub trait PerSidApplyAudit: Send + Sync {
    fn emit(&self, record: PerSidApplyAuditRecord);
}

/// No-op sink — useful for `with_noop_*` constructors in unit tests
/// that don't care about audit assertions.
#[derive(Default)]
pub struct NoopPerSidApplyAudit;
impl PerSidApplyAudit for NoopPerSidApplyAudit {
    fn emit(&self, _record: PerSidApplyAuditRecord) {}
}

#[derive(Debug, Clone)]
pub enum OrchestratorError {
    /// SID was empty — caller must filter before calling.
    EmptySid,
    /// the admin baseline principal was passed as a
    /// routing target. The baseline is a per-user DEFAULT resolved via the
    /// provider read-through when a real user's tray connects; it is never
    /// installed as its own machine-wide filter set. A real OS user always
    /// has an `S-…` SID, so this only fires on a programming error.
    BaselineNotRoutable,
    /// WFP plan execution failed. Carries the platform error formatted
    /// for audit/log.
    WfpFailed(String),
    /// The decider could not say who holds a filter set (a pause-flag read
    /// failed). Nothing was touched: an unknown answer must never strip a
    /// guard, and must never reinstall a paused user's.
    MembershipUnknown(String),
    /// The principal's rule book could not be read or decoded. Nothing was
    /// touched: what is installed stays until the book reads again.
    RulesUnreadable(String),
    /// The principal's route policy could not be read. Nothing was touched:
    /// the guard installed stays until the policy reads again.
    PolicyUnreadable(String),
    /// The scoped DNS cache could not be read. Keep the installed protection.
    CacheUnreadable(String),
}

impl std::fmt::Display for OrchestratorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySid => write!(f, "caller SID is empty"),
            Self::BaselineNotRoutable => {
                write!(f, "baseline principal is not a routable per-SID target")
            }
            Self::WfpFailed(m) => write!(f, "wfp plan failed: {m}"),
            Self::RulesUnreadable(m) => write!(f, "rule book unreadable, nothing changed: {m}"),
            Self::PolicyUnreadable(m) => {
                write!(f, "route policy unreadable, nothing changed: {m}")
            }
            Self::CacheUnreadable(m) => write!(f, "DNS cache unreadable, nothing changed: {m}"),
            Self::MembershipUnknown(m) => {
                write!(f, "who holds a filter set could not be decided: {m}")
            }
        }
    }
}

impl std::error::Error for OrchestratorError {}
