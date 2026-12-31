use std::sync::{Arc, Mutex};

use nrr_domain::browser_policy::{
    BrowserChoice, BrowserPolicyScope, BrowserProfile, BrowserWebRtcPreference,
};
use nrr_domain::canonical::{
    CanonicalAddressMatch, CanonicalRuleBook, CanonicalRuleSet, RuleAction,
};
use nrr_domain::decision_engine_input::match_sample;
use nrr_domain::decision_matching::{RequestedRouteDecision, ZonePriorityPolicy};
use nrr_domain::user_principal::UserPrincipal;
use nrr_shared::ipc::IpcClientProfile;
use nrr_shared::ipc_payloads::{
    valid_browser_hostname, BrowserPolicyField, BrowserPolicyGetRequest, BrowserPolicyGetResponse,
    BrowserPolicyQueryScope, BrowserPolicySecondarySetRequest, BrowserPolicySourceDto,
    BrowserRegionalChoiceDto, BrowserRegionalProfileDto, BrowserRegionalSnapshotDto,
    BrowserRegionalSnapshotState, BrowserSiteDecision, BrowserSiteRuleDto, BrowserSiteRulesDto,
    BrowserWebRtcPreferenceDto, BROWSER_POLICY_GET_VERSION, BROWSER_SITE_RULE_LIMIT,
};
use nrr_storage::{
    browser_policy::BrowserPolicyRepository,
    ip_insight_observation::{IpInsightRepository, ObservationSnapshot},
};
use rusqlite::Connection;

use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext,
    IpcRequestEnvelope, Prechecked,
};

use crate::per_sid_orchestrator::{BookSource, RulesProvider, RulesRead};

pub(super) struct BrowserPolicyGet {
    state: Option<Arc<Mutex<Connection>>>,
    rules: Option<Arc<dyn RulesProvider>>,
    fqdn: Option<Arc<dyn crate::fqdn_cache_lookup::FqdnCacheLookup>>,
}

impl BrowserPolicyGet {
    pub(super) fn new(
        state: Option<Arc<Mutex<Connection>>>,
        fqdn: Option<Arc<dyn crate::fqdn_cache_lookup::FqdnCacheLookup>>,
    ) -> Self {
        let rules = state.as_ref().map(|conn| {
            Arc::new(
                crate::production_rules_provider::ProductionRulesProvider::new(Arc::clone(conn)),
            ) as Arc<dyn RulesProvider>
        });
        Self { state, rules, fqdn }
    }

    fn site_rules(
        &self,
        principal: &UserPrincipal,
        routes: Option<(nrr_domain::RouteBehaviorMode, ZonePriorityPolicy)>,
    ) -> Option<BrowserSiteRulesDto> {
        match self
            .rules
            .as_ref()?
            .rules_read_with_source_for(principal.as_stored())
        {
            RulesRead::Rules(rules) => {
                let BookSource::Stored { revision_id, .. } = rules.source else {
                    return None;
                };
                Some(project_site_rules(
                    &rules.snapshot.rule_book,
                    revision_id,
                    routes,
                ))
            }
            RulesRead::NoPolicy => Some(BrowserSiteRulesDto::default()),
            RulesRead::Unreadable(_) => None,
        }
    }

    fn site_decision(
        &self,
        sid: &str,
        hostname: &str,
        route: Option<(nrr_domain::RouteBehaviorMode, ZonePriorityPolicy)>,
    ) -> BrowserSiteDecision {
        let Some((mode, zones)) = route else {
            return BrowserSiteDecision::Unknown;
        };
        let Some(rules) = &self.rules else {
            return BrowserSiteDecision::Unknown;
        };
        let book = match rules.rules_read_with_source_for(sid) {
            RulesRead::Rules(rules) if matches!(rules.source, BookSource::Stored { .. }) => {
                rules.snapshot.rule_book
            }
            RulesRead::NoPolicy => CanonicalRuleBook::default(),
            _ => return BrowserSiteDecision::Unknown,
        };
        let literal = hostname.parse().ok();
        let addresses = literal.map_or_else(
            || {
                self.fqdn
                    .as_ref()
                    .map_or_else(Vec::new, |cache| cache.ips_for_hostname(hostname))
            },
            |address| vec![address],
        );
        decide_browser_site(&book, hostname, &addresses, mode, zones)
    }
}
pub(super) struct BrowserPolicySecondarySet(pub Option<Arc<Mutex<Connection>>>);

pub(super) struct CheckedSecondarySet {
    principal: UserPrincipal,
    expected: BrowserProfile,
    desired: BrowserProfile,
    edits_country: bool,
}

fn regional_profile(dto: BrowserRegionalProfileDto) -> BrowserProfile {
    fn choice(value: Option<BrowserRegionalChoiceDto>) -> Option<BrowserChoice<String>> {
        value.map(|item| match item {
            BrowserRegionalChoiceDto::BrowserDefault => BrowserChoice::BrowserDefault,
            BrowserRegionalChoiceDto::FollowRoute => BrowserChoice::FollowRoute,
            BrowserRegionalChoiceDto::Configured { value } => BrowserChoice::Configured(value),
        })
    }
    BrowserProfile {
        country: choice(dto.country),
        language: choice(dto.language),
        timezone: choice(dto.timezone),
        webrtc: None,
    }
}

impl CheckedIpcHandler for BrowserPolicySecondarySet {
    type Checked = CheckedSecondarySet;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        if !matches!(
            ctx.client_profile,
            IpcClientProfile::GuiInteractive | IpcClientProfile::Tui
        ) {
            return Err(error(
                IpcErrorCode::Forbidden,
                "browser policy write refused",
            ));
        }
        let principal = ctx
            .caller_principal
            .as_ref()
            .filter(|value| personal(value))
            .cloned()
            .ok_or_else(|| error(IpcErrorCode::Unauthorized, "a personal caller is required"))?;
        if !request.payload.is_object() {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "expected a browser policy update object",
            ));
        }
        let edits_country = request.payload["expected"].get("country").is_some();
        if edits_country != request.payload["desired"].get("country").is_some() {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "incomplete country update",
            ));
        }
        for key in ["expected", "desired"] {
            let Some(profile) = request
                .payload
                .get(key)
                .and_then(serde_json::Value::as_object)
            else {
                return Err(error(
                    IpcErrorCode::MalformedRequest,
                    "expected a complete regional profile",
                ));
            };
            if !profile.contains_key("language") || !profile.contains_key("timezone") {
                return Err(error(
                    IpcErrorCode::MalformedRequest,
                    "expected both regional fields",
                ));
            }
        }
        let update: BrowserPolicySecondarySetRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid browser policy update",
                )
            })?;
        let expected = regional_profile(update.expected);
        let desired = regional_profile(update.desired);
        expected.validate().map_err(|_| {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid expected preference",
            )
        })?;
        desired
            .validate()
            .map_err(|_| error(IpcErrorCode::MalformedRequest, "invalid desired preference"))?;
        if (matches!(desired.language, Some(BrowserChoice::FollowRoute))
            && desired.language != expected.language)
            || (matches!(desired.timezone, Some(BrowserChoice::FollowRoute))
                && desired.timezone != expected.timezone)
            || (matches!(desired.country, Some(BrowserChoice::FollowRoute))
                && desired.country != expected.country)
        {
            return Err(error(
                IpcErrorCode::RecoveryRequired,
                "automatic selection is unavailable",
            ));
        }
        let unavailable = || error(IpcErrorCode::RecoveryRequired, "browser policy unavailable");
        let state = self.0.as_ref().ok_or_else(unavailable)?;
        let conn = state.lock().map_err(|_| unavailable())?;
        let scope = BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary);
        let current = BrowserPolicyRepository::new(&conn)
            .load(&principal, &scope)
            .map_err(|_| unavailable())?
            .unwrap_or_default();
        if current.language != expected.language
            || current.timezone != expected.timezone
            || (edits_country && current.country != expected.country)
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "browser policy changed; reload settings",
            ));
        }
        Ok(CheckedSecondarySet {
            principal,
            expected,
            desired,
            edits_country,
        })
    }

    fn execute(
        &self,
        checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        _ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let checked = checked.into_inner();
        let unavailable = || error(IpcErrorCode::RecoveryRequired, "browser policy unavailable");
        let state = self.0.as_ref().ok_or_else(unavailable)?;
        let conn = state.lock().map_err(|_| unavailable())?;
        let repo = BrowserPolicyRepository::new(&conn);
        let scope = BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary);
        let current = repo
            .load(&checked.principal, &scope)
            .map_err(|_| unavailable())?;
        let stored = current.clone().unwrap_or_default();
        if stored.language != checked.expected.language
            || stored.timezone != checked.expected.timezone
            || (checked.edits_country && stored.country != checked.expected.country)
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "browser policy changed; reload settings",
            ));
        }
        let desired = BrowserProfile {
            country: if checked.edits_country {
                checked.desired.country
            } else {
                stored.country
            },
            language: checked.desired.language,
            timezone: checked.desired.timezone,
            webrtc: stored.webrtc,
        };
        if !repo
            .replace_if_unchanged(&checked.principal, &scope, current.as_ref(), &desired)
            .map_err(|_| unavailable())?
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "browser policy changed; reload settings",
            ));
        }
        Ok(serde_json::json!({"saved": true}))
    }
}

impl IpcHandler for BrowserPolicyGet {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        let allowed = matches!(
            ctx.client_profile,
            IpcClientProfile::GuiInteractive | IpcClientProfile::Tui
        ) || (cfg!(any(windows, target_os = "linux"))
            && ctx.client_profile == IpcClientProfile::BrowserNative);
        if !allowed {
            return Err(error(
                IpcErrorCode::Forbidden,
                "browser policy read refused",
            ));
        }
        let principal = ctx
            .caller_principal
            .as_ref()
            .filter(|principal| personal(principal))
            .ok_or_else(|| error(IpcErrorCode::Unauthorized, "a personal caller is required"))?;
        if !request.payload.is_object() {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "expected a browser policy query object",
            ));
        }
        let query: BrowserPolicyGetRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid browser policy query",
                )
            })?;
        if let Some(hostname) = &query.hostname {
            if ctx.client_profile != IpcClientProfile::BrowserNative
                || query.scope != BrowserPolicyQueryScope::Secondary
            {
                return Err(error(
                    IpcErrorCode::Forbidden,
                    "browser site decision refused",
                ));
            }
            if !valid_browser_hostname(hostname) {
                return Err(error(
                    IpcErrorCode::MalformedRequest,
                    "invalid browser hostname",
                ));
            }
        }
        let (scope, source) = match query.scope {
            BrowserPolicyQueryScope::Global => {
                (BrowserPolicyScope::Global, BrowserPolicySourceDto::Global)
            }
            BrowserPolicyQueryScope::Secondary => (
                BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary),
                BrowserPolicySourceDto::Secondary,
            ),
        };
        if ctx.client_profile == IpcClientProfile::BrowserNative
            && query.scope != BrowserPolicyQueryScope::Secondary
        {
            return Err(error(
                IpcErrorCode::Forbidden,
                "browser policy scope refused",
            ));
        }
        let unavailable = || error(IpcErrorCode::RecoveryRequired, "browser policy unavailable");
        let state = self.state.as_ref().ok_or_else(unavailable)?;
        let (profile, regional_snapshot, routes) = {
            let conn = state.lock().map_err(|_| unavailable())?;
            let profile = BrowserPolicyRepository::new(&conn)
                .load(principal, &scope)
                .map_err(|_| unavailable())?
                .unwrap_or_default();
            let snapshot = if query.scope == BrowserPolicyQueryScope::Secondary {
                IpInsightRepository::new(&conn)
                    .latest(principal)
                    .map_err(|_| unavailable())?
                    .map(snapshot_dto)
            } else {
                None
            };
            let routes = (ctx.client_profile == IpcClientProfile::BrowserNative)
                .then(|| browser_route_settings(&conn, principal.as_stored()))
                .flatten();
            (profile, snapshot, routes)
        };
        let site_rules =
            if ctx.client_profile == IpcClientProfile::BrowserNative && query.hostname.is_none() {
                self.site_rules(principal, routes).map(|mut list| {
                    if list.omitted == 0 {
                        list.default_route = routes.map(|(mode, _)| mode.default_route_role());
                    } else if routes.is_none() {
                        list.explicit_domains = None;
                    }
                    list
                })
            } else {
                None
            };
        let site_decision = query
            .hostname
            .as_deref()
            .map(|host| self.site_decision(principal.as_stored(), host, routes));
        serde_json::to_value(BrowserPolicyGetResponse {
            version: BROWSER_POLICY_GET_VERSION,
            country: field(profile.country, source, |value| value),
            language: field(profile.language, source, |value| value),
            timezone: field(profile.timezone, source, |value| value),
            webrtc: if ctx.client_profile == IpcClientProfile::BrowserNative {
                BrowserPolicyField::Unknown
            } else {
                field(profile.webrtc, source, |value| match value {
                    BrowserWebRtcPreference::DisableNonProxiedUdp => {
                        BrowserWebRtcPreferenceDto::DisableNonProxiedUdp
                    }
                })
            },
            regional_snapshot,
            site_rules,
            site_decision,
        })
        .map_err(|_| error(IpcErrorCode::Internal, "encode browser policy"))
    }
}

fn browser_route_settings(
    conn: &Connection,
    sid: &str,
) -> Option<(nrr_domain::RouteBehaviorMode, ZonePriorityPolicy)> {
    use nrr_storage::route_bindings::BehaviorMode;

    let (policy, _) =
        crate::production_handlers_misc::effective_route_policy_record(conn, sid).ok()?;
    if !policy.secondary.as_ref()?.user_confirmed
        || nrr_storage::pause_state::RoutingPauseStateRepository::new(conn)
            .is_paused(sid)
            .ok()?
    {
        return None;
    }
    let mode = match policy.mode {
        BehaviorMode::PreferPrimary => nrr_domain::RouteBehaviorMode::PreferPrimary,
        BehaviorMode::PreferSecondaryWhenAvailable => {
            nrr_domain::RouteBehaviorMode::PreferSecondaryWhenAvailable
        }
    };
    Some((
        mode,
        ZonePriorityPolicy {
            prefer_ip: !policy.zone_priority_over_ip,
        },
    ))
}

fn decide_browser_site(
    book: &CanonicalRuleBook,
    host: &str,
    addresses: &[std::net::IpAddr],
    mode: nrr_domain::RouteBehaviorMode,
    zones: ZonePriorityPolicy,
) -> BrowserSiteDecision {
    use nrr_domain::decision_matching::MatchClass;
    use nrr_shared::RouteRole;

    if addresses.len() > 32 {
        return BrowserSiteDecision::Unknown;
    }
    if book.total_enabled_count() > 4096 {
        return BrowserSiteDecision::Unknown;
    }
    let verdict = |decision| match decision {
        RequestedRouteDecision::MatchedRoute { candidate }
            if candidate.action == RuleAction::Route =>
        {
            Some(candidate.route_role)
        }
        RequestedRouteDecision::DefaultRoute { .. } => Some(mode.default_route_role()),
        _ => None,
    };
    let hostname = host.parse::<std::net::IpAddr>().is_err().then_some(host);
    let base = match_sample(book, hostname, None, None, zones, mode);
    let samples = if addresses.is_empty() {
        vec![None]
    } else {
        addresses.iter().copied().map(Some).collect()
    };
    let Some(role) = verdict(match_sample(book, hostname, samples[0], None, zones, mode)) else {
        return BrowserSiteDecision::Unknown;
    };
    // Test unseen addresses and unavailable app identity conservatively. A
    // relevant rule that could change the winner makes this sample unknown.
    let effects = |rule: &nrr_domain::canonical::CanonicalRule, owner| {
        rule.enabled && (rule.action != RuleAction::Route || owner != role)
    };
    let mut possible = book.clone();
    for (set, output, owner) in [
        (&book.primary, &mut possible.primary, RouteRole::Primary),
        (
            &book.secondary,
            &mut possible.secondary,
            RouteRole::Secondary,
        ),
    ] {
        let mut rules = set.rules().to_vec();
        for rule in set.rules().iter().filter(|rule| effects(rule, owner)) {
            let address_dependent = matches!(
                rule.address_match,
                Some(
                    CanonicalAddressMatch::ExactIp(_)
                        | CanonicalAddressMatch::Subnet(_)
                        | CanonicalAddressMatch::IpRange(_)
                )
            );
            if addresses.is_empty() && address_dependent {
                let higher_name = matches!(&base, RequestedRouteDecision::MatchedRoute { candidate }
                    if matches!(candidate.match_class, MatchClass::ExactFqdn | MatchClass::SuffixDomain)
                        || (!zones.prefer_ip && candidate.match_class == MatchClass::Zone));
                if !higher_name
                    || matches!(rule.address_match, Some(CanonicalAddressMatch::ExactIp(_)))
                        && rule.action == RuleAction::Block
                {
                    return BrowserSiteDecision::Unknown;
                }
            }
            if rule.app_match.is_some() {
                if rule.address_match.is_none() && rule.action != RuleAction::Route {
                    return BrowserSiteDecision::Unknown;
                }
                if rule.address_match.is_none() {
                    if samples.iter().any(|ip| {
                        !match_sample(book, hostname, *ip, None, zones, mode).is_rule_matched()
                    }) {
                        return BrowserSiteDecision::Unknown;
                    }
                } else {
                    let mut alternative = rule.clone();
                    alternative.app_match = None;
                    rules.push(alternative);
                }
            }
        }
        *output = CanonicalRuleSet::from_rules(rules);
    }
    if samples.iter().any(|ip| {
        verdict(match_sample(book, hostname, *ip, None, zones, mode)) != Some(role)
            || verdict(match_sample(&possible, hostname, *ip, None, zones, mode)) != Some(role)
    }) {
        return BrowserSiteDecision::Unknown;
    }
    match role {
        RouteRole::Primary => BrowserSiteDecision::Primary,
        RouteRole::Secondary => BrowserSiteDecision::Secondary,
    }
}

// Each projected secondary name has an unconditional exact or apex route.
// Only an exact match or the same longest suffix can compete there. A zone
// excludes its own apex, and an explicit suffix supersedes an any-zone rule.
// Check the two global vetoes first, then reuse the actual matcher per name.
// Group the entire book once, including rows beyond the presentation limit.
fn secondary_decisions(
    book: &CanonicalRuleBook,
    entries: &[BrowserSiteRuleDto],
    mode: nrr_domain::RouteBehaviorMode,
    zones: ZonePriorityPolicy,
) -> Vec<BrowserSiteDecision> {
    use nrr_domain::canonical::CanonicalRule;
    use std::collections::BTreeMap;

    let unknown = || vec![BrowserSiteDecision::Unknown; entries.len()];
    if book.total_enabled_count() > 4096 {
        return unknown();
    }
    let mut groups = BTreeMap::<&str, [Vec<CanonicalRule>; 2]>::new();
    for (index, set) in [&book.primary, &book.secondary].into_iter().enumerate() {
        for rule in set.rules().iter().filter(|rule| rule.enabled) {
            match &rule.address_match {
                Some(CanonicalAddressMatch::ExactIp(_)) | None
                    if rule.action == RuleAction::Block =>
                {
                    return unknown();
                }
                Some(
                    CanonicalAddressMatch::ExactFqdn(host)
                    | CanonicalAddressMatch::SuffixDomain(host),
                ) => {
                    groups.entry(host).or_default()[index].push(rule.clone());
                }
                _ => {}
            }
        }
    }
    let mut decisions = BTreeMap::new();
    entries
        .iter()
        .map(|entry| {
            let (BrowserSiteRuleDto::Exact { host } | BrowserSiteRuleDto::Suffix { host }) = entry;
            *decisions.entry(host).or_insert_with(|| {
                let Some([primary, secondary]) = groups.remove(host.as_str()) else {
                    return BrowserSiteDecision::Unknown;
                };
                if !valid_browser_hostname(host)
                    || !host
                        .rsplit('.')
                        .next()
                        .is_some_and(|label| label.bytes().any(|byte| byte.is_ascii_alphabetic()))
                    || primary
                        .iter()
                        .chain(&secondary)
                        .any(|rule| rule.app_match.is_some())
                {
                    return BrowserSiteDecision::Unknown;
                }
                let candidates = CanonicalRuleBook {
                    primary: CanonicalRuleSet::from_rules(primary),
                    secondary: CanonicalRuleSet::from_rules(secondary),
                };
                decide_browser_site(&candidates, host, &[], mode, zones)
            })
        })
        .collect()
}

fn project_site_rules(
    book: &CanonicalRuleBook,
    revision: String,
    routes: Option<(nrr_domain::RouteBehaviorMode, ZonePriorityPolicy)>,
) -> BrowserSiteRulesDto {
    let mut list = BrowserSiteRulesDto {
        revision: Some(revision),
        ..Default::default()
    };
    let mut remaining = BROWSER_SITE_RULE_LIMIT;
    // Name matches outrank plain address routes. A block, an application
    // condition, a zone or a truncated projection invalidates this proof.
    let mut complete_names = book.total_enabled_count() <= 4096;
    for (set, output) in [
        (&book.primary, &mut list.primary),
        (&book.secondary, &mut list.secondary),
    ] {
        let mut seen = std::collections::BTreeSet::new();
        for rule in set.rules().iter().filter(|rule| rule.enabled) {
            let selector = match (&rule.address_match, &rule.app_match, rule.action) {
                (Some(CanonicalAddressMatch::ExactFqdn(host)), None, RuleAction::Route) => {
                    Some(BrowserSiteRuleDto::Exact { host: host.clone() })
                }
                (Some(CanonicalAddressMatch::SuffixDomain(host)), None, RuleAction::Route) => {
                    Some(BrowserSiteRuleDto::Suffix { host: host.clone() })
                }
                _ => None,
            };
            if let Some(selector) = selector {
                if remaining > 0 {
                    if !seen.insert(selector.clone()) {
                        continue;
                    }
                    let (BrowserSiteRuleDto::Exact { host } | BrowserSiteRuleDto::Suffix { host }) =
                        &selector;
                    complete_names &= valid_browser_hostname(host)
                        && host.rsplit('.').next().is_some_and(|label| {
                            label.bytes().any(|byte| byte.is_ascii_alphabetic())
                        });
                    output.push(selector);
                    remaining -= 1;
                    continue;
                }
                complete_names = false;
            } else {
                complete_names &= rule.action == RuleAction::Route
                    && rule.app_match.is_none()
                    && matches!(
                        rule.address_match,
                        Some(
                            CanonicalAddressMatch::ExactIp(_)
                                | CanonicalAddressMatch::Subnet(_)
                                | CanonicalAddressMatch::IpRange(_)
                        )
                    );
            }
            list.omitted = list.omitted.saturating_add(1);
        }
    }
    if list.omitted > 0 && !list.secondary.is_empty() {
        if complete_names {
            list.explicit_domains = Some(true);
        } else if let Some((mode, zones)) = routes {
            list.secondary_decisions =
                Some(secondary_decisions(book, &list.secondary, mode, zones));
        }
    }
    list
}

fn snapshot_dto(snapshot: ObservationSnapshot) -> BrowserRegionalSnapshotDto {
    let ip = snapshot.observation.ip;
    BrowserRegionalSnapshotDto {
        state: if snapshot.current {
            BrowserRegionalSnapshotState::Current
        } else {
            BrowserRegionalSnapshotState::Stale
        },
        ip: ip.to_string(),
        family: if ip.is_ipv4() { 4 } else { 6 },
        generation: snapshot
            .connection_generation
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        provider: snapshot.observation.provider,
        country: snapshot.observation.country,
        timezone: snapshot.observation.timezone,
        observed_at: snapshot.observation.observed_at,
    }
}

fn personal(principal: &UserPrincipal) -> bool {
    let stored = principal.as_stored();
    !principal.is_baseline()
        && !stored.is_empty()
        && stored != UserPrincipal::baseline().as_stored()
}

fn field<T, U>(
    value: Option<BrowserChoice<T>>,
    source: BrowserPolicySourceDto,
    encode: impl FnOnce(T) -> U,
) -> BrowserPolicyField<U> {
    match value {
        None => BrowserPolicyField::Unknown,
        Some(BrowserChoice::BrowserDefault) => BrowserPolicyField::BrowserDefault { source },
        Some(BrowserChoice::FollowRoute) => BrowserPolicyField::FollowRoute { source },
        Some(BrowserChoice::Configured(value)) => BrowserPolicyField::Configured {
            source,
            value: encode(value),
        },
    }
}

fn error(code: IpcErrorCode, message: &'static str) -> IpcError {
    IpcError {
        code,
        message: message.into(),
        diagnostics_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::IpcOperationClass;
    use nrr_domain::browser_policy::BrowserProfile;
    use nrr_shared::ipc::{IpcOperationName, IPC_PROTOCOL_VERSION};
    use nrr_storage::{
        ip_insight_observation::{IpInsightRepository, Observation},
        repository::MigrationRunner,
        SqliteMigrationRunner,
    };
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn mixed_browser_policy_uses_known_ip_and_withholds_conflicting_answers() {
        use nrr_domain::canonical::CanonicalRule;
        use nrr_domain::RouteBehaviorMode::{PreferPrimary, PreferSecondaryWhenAvailable};

        let address: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let rule = |name: &str, address_match, action| CanonicalRule {
            id: nrr_domain::RuleId(name.into()),
            enabled: true,
            address_match: Some(address_match),
            app_match: None,
            comment: String::new(),
            action,
            origin: None,
        };
        let policy = CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![rule(
                "ip-block",
                CanonicalAddressMatch::ExactIp(address),
                RuleAction::Block,
            )]),
            secondary: CanonicalRuleSet::from_rules(vec![rule(
                "shop-route",
                CanonicalAddressMatch::ExactFqdn("shop.example".into()),
                RuleAction::Route,
            )]),
        };
        let decide = |book: &CanonicalRuleBook, ips: &[IpAddr], mode| {
            decide_browser_site(
                book,
                "shop.example",
                ips,
                mode,
                ZonePriorityPolicy::default(),
            )
        };
        let other: IpAddr = Ipv4Addr::new(192, 0, 2, 2).into();
        assert_eq!(
            decide(&policy, &[other], PreferPrimary),
            BrowserSiteDecision::Secondary
        );
        assert_eq!(
            decide(&policy, &[other, address], PreferPrimary),
            BrowserSiteDecision::Unknown
        );
        assert_eq!(
            decide(&policy, &[], PreferPrimary),
            BrowserSiteDecision::Unknown
        );
        assert_eq!(
            decide(
                &CanonicalRuleBook::default(),
                &[],
                PreferSecondaryWhenAvailable
            ),
            BrowserSiteDecision::Secondary
        );
    }

    #[test]
    fn mixed_ip_routes_can_prepare_domains_but_an_ip_block_or_truncation_cannot() {
        use nrr_domain::canonical::CanonicalRule;
        let rule = |name: &str, address_match, action| CanonicalRule {
            id: nrr_domain::RuleId(name.into()),
            enabled: true,
            address_match: Some(address_match),
            app_match: None,
            comment: String::new(),
            action,
            origin: None,
        };
        let project = |action, count: usize| {
            let book = CanonicalRuleBook {
                primary: CanonicalRuleSet::from_rules(vec![rule(
                    "ip",
                    CanonicalAddressMatch::ExactIp(Ipv4Addr::LOCALHOST.into()),
                    action,
                )]),
                secondary: CanonicalRuleSet::from_rules(
                    (0..count)
                        .map(|i| {
                            let name = format!("s{i}.example");
                            rule(
                                &name,
                                CanonicalAddressMatch::SuffixDomain(name.clone()),
                                RuleAction::Route,
                            )
                        })
                        .collect(),
                ),
            };
            serde_json::to_value(project_site_rules(&book, "mixed".into(), None))
                .expect("projection")
        };
        let safe = project(RuleAction::Route, 1);
        assert_eq!(safe["omitted"], 1);
        assert!(safe.get("default_route").is_none());
        assert_eq!(safe["explicit_domains"], true);
        assert!(project(RuleAction::Block, 1)
            .get("explicit_domains")
            .is_none());
        assert!(project(RuleAction::Route, BROWSER_SITE_RULE_LIMIT + 1)
            .get("explicit_domains")
            .is_none());
    }

    #[test]
    fn mixed_list_prepares_every_apex_without_crossing_app_or_block_boundaries() {
        use nrr_domain::canonical::{CanonicalAppMatch, CanonicalAppPattern, CanonicalRule};
        let rule = |index: usize, action| CanonicalRule {
            id: nrr_domain::RuleId(format!("r{index}")),
            enabled: true,
            address_match: Some(CanonicalAddressMatch::ExactFqdn(format!(
                "shop{index:03}.example"
            ))),
            app_match: None,
            comment: String::new(),
            action,
            origin: None,
        };
        let mut conditional = rule(2, RuleAction::Route);
        conditional.app_match = Some(CanonicalAppMatch {
            pattern: CanonicalAppPattern::Exact("browser".into()),
            include_child_processes: false,
            override_requested: false,
        });
        let mut book = CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![
                rule(0, RuleAction::Route),
                rule(1, RuleAction::Block),
                conditional.clone(),
            ]),
            secondary: CanonicalRuleSet::from_rules(
                (0..BROWSER_SITE_RULE_LIMIT - 1)
                    .map(|index| {
                        let mut item = rule(index, RuleAction::Route);
                        item.address_match = Some(CanonicalAddressMatch::SuffixDomain(format!(
                            "shop{index:03}.example"
                        )));
                        item
                    })
                    .collect(),
            ),
        };
        let report = |book: &CanonicalRuleBook| {
            let routes = (
                nrr_domain::RouteBehaviorMode::PreferPrimary,
                ZonePriorityPolicy::default(),
            );
            serde_json::to_value(project_site_rules(book, "batch-1".into(), Some(routes)))
                .expect("projection")
        };
        let list = report(&book);
        assert_eq!(list["revision"], "batch-1");
        let batch = &list["secondary_decisions"];
        assert_eq!(batch[16], "secondary");
        assert_eq!(batch[0], "primary");
        assert_eq!(batch[1], "unknown");
        assert_eq!(batch[2], "unknown");
        assert_eq!(batch[BROWSER_SITE_RULE_LIMIT - 2], "secondary");
        assert!(list.get("explicit_domains").is_none());
        conditional.address_match = None;
        conditional.action = RuleAction::Block;
        book.primary = CanonicalRuleSet::from_rules(vec![conditional]);
        assert_eq!(report(&book)["secondary_decisions"][16], "unknown");
        let mut veto = rule(3, RuleAction::Block);
        veto.address_match = Some(CanonicalAddressMatch::ExactIp(Ipv4Addr::LOCALHOST.into()));
        book.primary = CanonicalRuleSet::from_rules(vec![veto]);
        assert_eq!(report(&book)["secondary_decisions"][16], "unknown");
    }

    #[test]
    fn browser_rule_projection_keeps_both_roles_and_omits_non_site_rules() {
        use nrr_domain::canonical::{CanonicalRule, CanonicalRuleSet};

        let rule = |id: &str, address_match, action, enabled| CanonicalRule {
            id: nrr_domain::RuleId(id.into()),
            enabled,
            address_match: Some(address_match),
            app_match: None,
            comment: "private comment".into(),
            action,
            origin: None,
        };
        let exact = || CanonicalAddressMatch::ExactFqdn("docs.example".into());
        let book = CanonicalRuleBook {
            primary: CanonicalRuleSet::from_rules(vec![
                rule("p", exact(), RuleAction::Route, true),
                rule("duplicate", exact(), RuleAction::Route, true),
                rule("disabled", exact(), RuleAction::Route, false),
            ]),
            secondary: CanonicalRuleSet::from_rules(vec![
                rule(
                    "s",
                    CanonicalAddressMatch::SuffixDomain("media.example".into()),
                    RuleAction::Route,
                    true,
                ),
                rule("blocked", exact(), RuleAction::Block, true),
                rule(
                    "ip",
                    CanonicalAddressMatch::ExactIp(Ipv4Addr::LOCALHOST.into()),
                    RuleAction::Route,
                    true,
                ),
            ]),
        };
        assert_eq!(
            serde_json::to_value(project_site_rules(&book, "revision-7".into(), None))
                .expect("encode rule summary"),
            json!({
                "revision":"revision-7",
                "primary":[{"kind":"exact","host":"docs.example"}],
                "secondary":[{"kind":"suffix","host":"media.example"}],
                "omitted":2,
            })
        );
    }

    #[test]
    fn simultaneous_secondary_writes_from_two_editors_do_not_lose_an_update() {
        let conn = Connection::open_in_memory().expect("state DB");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate state DB");
        let state = Arc::new(Mutex::new(runner.into_connection()));
        let handler = Arc::new(BrowserPolicySecondarySet(Some(state.clone())));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let workers: Vec<_> = ["en-GB", "fr-CA"].into_iter().map(|language| {
            let handler = handler.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let ctx = IpcRequestContext { client_profile: IpcClientProfile::Tui, caller_is_elevated: false, caller_principal: Some(UserPrincipal::from_linux_uid(13)), caller_pid: None };
                let request = IpcRequestEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION, request_id: language.into(), correlation_id: None,
                    operation: IpcOperationName::BrowserPolicySecondarySet,
                    operation_class: IpcOperationClass::UserScopedConfiguration, confirmation_token: None,
                    payload: json!({"expected": {"language": null, "timezone": null}, "desired": {"language": {"state": "configured", "value": language}, "timezone": null}}),
                };
                barrier.wait();
                handler.handle(&request, &ctx)
            })
        }).collect();
        let results: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().expect("editor"))
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|result| matches!(result, Err(error) if error.code == IpcErrorCode::BusyConflict)).count(), 1);
    }

    #[test]
    fn secondary_write_rejects_stale_editor_and_preserves_webrtc_and_other_users() {
        let conn = Connection::open_in_memory().expect("state DB");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate state DB");
        let conn = runner.into_connection();
        let alice = UserPrincipal::from_linux_uid(13);
        let bob = UserPrincipal::from_linux_uid(14);
        let scope = BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary);
        BrowserPolicyRepository::new(&conn)
            .replace(
                &alice,
                &scope,
                &BrowserProfile {
                    webrtc: Some(BrowserChoice::Configured(
                        BrowserWebRtcPreference::DisableNonProxiedUdp,
                    )),
                    ..Default::default()
                },
            )
            .expect("store independent WebRTC preference");
        let state = Arc::new(Mutex::new(conn));
        let handler = BrowserPolicySecondarySet(Some(state.clone()));
        let ctx = IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: false,
            caller_principal: Some(alice.clone()),
            caller_pid: None,
        };
        let request = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "secondary-write".into(),
            correlation_id: None,
            operation: IpcOperationName::BrowserPolicySecondarySet,
            operation_class: IpcOperationClass::UserScopedConfiguration,
            confirmation_token: None,
            payload: json!({
                "expected": {"language": null, "timezone": null},
                "desired": {"language": {"state": "configured", "value": "fr-CA"}, "timezone": {"state": "browser-default"}}
            }),
        };
        let mut bad = request.clone();
        bad.payload["desired"]["webrtc"] = json!({"state": "browser-default"});
        assert_eq!(
            handler.handle(&bad, &ctx).expect_err("extra field").code,
            IpcErrorCode::MalformedRequest
        );
        bad = request.clone();
        bad.payload["desired"]["language"] = json!({"state": "follow-route"});
        assert_eq!(
            handler
                .handle(&bad, &ctx)
                .expect_err("automatic mode unavailable")
                .code,
            IpcErrorCode::RecoveryRequired
        );
        let mut browser_ctx = ctx.clone();
        browser_ctx.client_profile = IpcClientProfile::BrowserNative;
        assert_eq!(
            handler
                .handle(&request, &browser_ctx)
                .expect_err("browser cannot write")
                .code,
            IpcErrorCode::Forbidden
        );
        handler.handle(&request, &ctx).expect("first write");
        assert_eq!(
            handler
                .handle(&request, &ctx)
                .expect_err("stale snapshot")
                .code,
            IpcErrorCode::BusyConflict
        );
        let conn = state.lock().expect("state lock");
        let repo = BrowserPolicyRepository::new(&conn);
        let saved = repo.load(&alice, &scope).expect("read").expect("profile");
        assert_eq!(
            saved.language,
            Some(BrowserChoice::Configured("fr-CA".into()))
        );
        assert_eq!(
            saved.webrtc,
            Some(BrowserChoice::Configured(
                BrowserWebRtcPreference::DisableNonProxiedUdp
            ))
        );
        assert_eq!(repo.load(&bob, &scope).expect("other user"), None);
        assert_eq!(
            repo.load(
                &alice,
                &BrowserPolicyScope::Route(nrr_domain::RouteRole::Primary)
            )
            .expect("primary"),
            None
        );
    }

    #[test]
    fn browser_policy_read_is_personal_and_browser_profile_is_secondary_only() {
        let conn = Connection::open_in_memory().expect("state DB");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate state DB");
        let conn = runner.into_connection();
        let alice = UserPrincipal::from_linux_uid(13);
        let bob = UserPrincipal::from_linux_uid(14);
        BrowserPolicyRepository::new(&conn)
            .replace(
                &alice,
                &BrowserPolicyScope::Global,
                &BrowserProfile {
                    language: Some(BrowserChoice::Configured("fr-CA".into())),
                    timezone: Some(BrowserChoice::BrowserDefault),
                    ..Default::default()
                },
            )
            .expect("store Alice's preferences");
        BrowserPolicyRepository::new(&conn)
            .replace(
                &alice,
                &BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary),
                &BrowserProfile {
                    language: Some(BrowserChoice::FollowRoute),
                    timezone: Some(BrowserChoice::Configured("Europe/Paris".into())),
                    ..Default::default()
                },
            )
            .expect("store Alice's secondary preferences");
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let observations = IpInsightRepository::new(&conn);
        assert!(observations
            .begin(&alice, ip, [7; 32], None)
            .expect("begin observation"));
        assert!(observations
            .commit(
                &alice,
                [7; 32],
                &Observation {
                    ip,
                    provider: "ip2location.io".into(),
                    country: Some("CY".into()),
                    timezone: Some("Asia/Nicosia".into()),
                    observed_at: 123,
                },
            )
            .expect("commit observation"));

        let handler = BrowserPolicyGet {
            state: Some(Arc::new(Mutex::new(conn))),
            rules: None,
            fqdn: None,
        };
        let request = |payload| IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "browser-policy-test".into(),
            correlation_id: None,
            operation: IpcOperationName::BrowserPolicyGet,
            operation_class: IpcOperationClass::ReadSnapshot,
            confirmation_token: None,
            payload,
        };
        let ctx = |caller_principal, client_profile| IpcRequestContext {
            client_profile,
            caller_is_elevated: true,
            caller_principal,
            caller_pid: None,
        };
        let from_alice = ctx(Some(alice.clone()), IpcClientProfile::GuiInteractive);
        let from_bob = ctx(Some(bob), IpcClientProfile::Tui);
        assert_eq!(
            handler
                .handle(&request(json!({"scope": "secondary"})), &from_alice)
                .expect("Alice's secondary reply"),
            json!({
                "version": 1,
                "language": {"state": "follow-route", "source": "secondary"},
                "timezone": {"state": "configured", "source": "secondary", "value": "Europe/Paris"},
                "webrtc": {"state": "unknown"},
                "regional_snapshot": {
                    "state": "current", "ip": "192.0.2.1", "family": 4,
                    "generation": "0707070707070707070707070707070707070707070707070707070707070707",
                    "provider": "ip2location.io", "country": "CY", "timezone": "Asia/Nicosia", "observed_at": 123,
                },
            })
        );
        assert_eq!(
            handler
                .handle(&request(json!({"scope": "secondary"})), &from_bob)
                .expect("Bob's secondary reply")["language"]["state"],
            "unknown"
        );
        assert_eq!(
            handler
                .handle(&request(json!({})), &from_alice)
                .expect("Alice's reply"),
            json!({
                "version": 1,
                "language": {"state": "configured", "source": "global", "value": "fr-CA"},
                "timezone": {"state": "browser-default", "source": "global"},
                "webrtc": {"state": "unknown"},
            })
        );
        assert_eq!(
            handler
                .handle(&request(json!({})), &from_bob)
                .expect("Bob's reply"),
            json!({
                "version": 1,
                "language": {"state": "unknown"},
                "timezone": {"state": "unknown"},
                "webrtc": {"state": "unknown"},
            })
        );
        for payload in [
            json!({"sid": alice.as_stored()}),
            json!({"scope": "primary"}),
            json!([]),
            json!(null),
        ] {
            assert_eq!(
                handler
                    .handle(&request(payload), &from_bob)
                    .expect_err("invalid payload")
                    .code,
                IpcErrorCode::MalformedRequest
            );
        }
        for principal in [None, Some(UserPrincipal::baseline())] {
            let no_personal_identity = ctx(principal, IpcClientProfile::GuiInteractive);
            assert_eq!(
                handler
                    .handle(&request(json!({})), &no_personal_identity)
                    .expect_err("no personal identity")
                    .code,
                IpcErrorCode::Unauthorized
            );
        }
        let browser = ctx(Some(alice), IpcClientProfile::BrowserNative);
        #[cfg(any(windows, target_os = "linux"))]
        {
            let reply = handler
                .handle(&request(json!({"scope":"secondary"})), &browser)
                .expect("personal secondary policy");
            assert_eq!(reply["webrtc"]["state"], "unknown");
        }
        assert_eq!(
            handler
                .handle(&request(json!({})), &browser)
                .expect_err("browser profile")
                .code,
            IpcErrorCode::Forbidden
        );
    }
}
