//! Read-only checks around the native inventory. WTS enumerates visible sessions,
//! and IP Helper observes the service's compartment. Neither is packet evidence.

use super::boot_budgets::with_budget;
use nrr_domain::{enforcement_mode::EnforcementMode, user_principal::UserPrincipal};
use nrr_platform_api::{
    active_principals::ActivePrincipalSource,
    enforcement::{
        DstMatch, EgressConstraint, EgressRef, EnforcementPlan, PrecedenceClass, RouteTableRef,
        Verdict,
    },
    route_table::RouteTablePort,
};
use nrr_platform_windows::{
    win32_ffi::console_session::ManagedWtsPrincipals, windows_api::WindowsUnboundRouteObservation,
    PlatformError, ProductionWindowsApi,
};
use nrr_service_runtime::{managed_policy_manifest, route_coordinator::adapter_binding_matches};
use nrr_storage::{
    managed_policy_transition::ManagedTransitionManifest, route_bindings::RouteBindingsRepository,
    service_stability_config::ServiceStabilityConfigRepository,
};
use rusqlite::Connection;
use std::{
    collections::BTreeSet,
    net::IpAddr,
    time::{Duration, Instant},
};

mod dns;

const MAX_PATHS: usize = 4096;
const TIME_LIMIT: Duration = Duration::from_secs(5);
// Two route and WTS reads around the bounded PowerShell DNS readback.
const LIVE_TIME_LIMIT: Duration = Duration::from_secs(31);

#[derive(Debug, PartialEq, Eq)]
struct ExpectedPath {
    principal: String,
    destination: IpAddr,
    secondary: bool,
    metric: u32,
    binding: String,
}

#[derive(Debug, PartialEq, Eq)]
struct Expected {
    subjects: BTreeSet<String>,
    paths: Vec<ExpectedPath>,
}

pub(crate) fn supported_routes(plan: &EnforcementPlan) -> bool {
    use nrr_shared::RouteRole;
    if !plan.policy_rules.is_empty() || plan.routes.len() > MAX_PATHS {
        return false;
    }
    let mut routes = std::collections::HashMap::new();
    for route in &plan.routes {
        if route.table != RouteTableRef::Main
            || !matches!(route.dst, DstMatch::HostV4(_) | DstMatch::HostV6(_))
            || !matches!(route.egress, EgressRef::Primary | EgressRef::Secondary)
            || routes.insert(route.dst, &route.egress).is_some()
        {
            return false;
        }
    }
    plan.flows
        .iter()
        .all(|flow| match (flow.verdict, flow.precedence.class) {
            (Verdict::Permit, PrecedenceClass::RouteRule(role)) => matches!(
                (role, routes.get(&flow.flow.dst).copied()),
                (RouteRole::Secondary, Some(EgressRef::Secondary))
                    | (RouteRole::Primary, Some(EgressRef::Primary))
            ),
            (Verdict::Permit, PrecedenceClass::KillSwitchPermit) => {
                flow.egress == EgressConstraint::OnlyVia(EgressRef::Secondary)
                    && routes.get(&flow.flow.dst).copied() == Some(&EgressRef::Secondary)
            }
            (Verdict::Permit, _) => false,
            _ => true,
        })
}

fn expected(
    conn: &Connection,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
    require_mode_b: bool,
) -> Result<Expected, String> {
    let plans = managed_policy_manifest::decode(manifest)?;
    let mut subjects = BTreeSet::new();
    let mut paths = Vec::new();
    let read = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    if require_mode_b
        && ServiceStabilityConfigRepository::new(&read)
            .get_or_default()
            .map_err(|error| error.to_string())?
            .enforcement_mode
            != EnforcementMode::Resolver
    {
        return Err("Windows managed DNS readback requires Mode B".into());
    }
    let repo = RouteBindingsRepository::new(&read);
    for pair in plans {
        let plan = if proposed {
            pair.proposed
        } else {
            pair.previous
        };
        let sid = plan.principal.as_stored();
        if !subjects.insert(sid.to_owned()) || !supported_routes(&plan) {
            return Err("unsupported Windows subject or route set".into());
        }
        if plan.routes.is_empty() {
            continue;
        }
        // The book can be shared, but each subject retains its own bindings.
        let bindings = repo.load_for_sid(sid).map_err(|error| error.to_string())?;
        for route in plan.routes {
            if paths.len() >= MAX_PATHS {
                return Err("Windows route observation limit exceeded".into());
            }
            let destination = match route.dst {
                DstMatch::HostV4(ip) => IpAddr::V4(ip),
                DstMatch::HostV6(ip) => IpAddr::V6(ip),
                _ => return Err("Windows readback requires an exact host".into()),
            };
            let binding = match route.egress {
                EgressRef::Primary => bindings.primary.as_ref(),
                EgressRef::Secondary => bindings.secondary.as_ref(),
                _ => None,
            }
            .filter(|binding| binding.user_confirmed)
            .ok_or("Windows route lacks a confirmed binding")?;
            let id = binding.stable_id.to_ascii_lowercase();
            if !["win-adapter:", "win-mac:", "win-ifindex-mac:"]
                .iter()
                .any(|prefix| {
                    id.strip_prefix(prefix)
                        .is_some_and(|suffix| !suffix.is_empty())
                })
            {
                return Err("Windows route lacks a durable adapter identity".into());
            }
            paths.push(ExpectedPath {
                principal: sid.to_owned(),
                destination,
                secondary: route.egress == EgressRef::Secondary,
                metric: route.metric,
                binding: id,
            });
        }
    }
    read.commit().map_err(|e| e.to_string())?;
    Ok(Expected { subjects, paths })
}

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    visible: BTreeSet<String>,
    routes: Vec<WindowsUnboundRouteObservation>,
}

/// Keep both sides of the comparison. Two individually valid reads can
/// describe different users, bindings, gateways or source addresses.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LivePaths {
    request: Expected,
    observation: Observation,
}

impl LivePaths {
    /// The plan alone supplies neither an interface nor proof that IP Helper
    /// selected it. Pair each checked route with its own subject and family.
    pub(crate) fn secondary_luid(
        &self,
        principal: &UserPrincipal,
        destination: IpAddr,
    ) -> Option<std::num::NonZeroU64> {
        let index = self.request.paths.iter().position(|path| {
            path.principal == principal.as_stored()
                && path.destination == destination
                && path.secondary
        })?;
        let observed = self.observation.routes.get(index)?;
        (observed.destination == destination).then_some(observed.interface_luid)
    }

    pub(crate) fn require_same(&self, fresh: &Self) -> Result<(), String> {
        if self != fresh {
            return Err("Windows managed sessions, bindings or routes changed".into());
        }
        Ok(())
    }
}

fn covered(
    subjects: &BTreeSet<String>,
    visible: &[UserPrincipal],
) -> Result<BTreeSet<String>, String> {
    let users: BTreeSet<_> = visible
        .iter()
        .map(|user| user.as_stored().to_owned())
        .collect();
    if users.is_empty() || !users.is_subset(subjects) {
        return Err("Windows session coverage is empty or outside the pinned policy".into());
    }
    Ok(users)
}

// IP Helper reports IfIndex and Ipv6IfIndex independently. Never borrow
// the other family's index if the requested one is missing.
fn route_index(destination: IpAddr, ipv4_index: u32, ipv6_index: u32) -> u32 {
    match destination {
        IpAddr::V4(_) => ipv4_index,
        IpAddr::V6(_) => ipv6_index,
    }
}

fn observe(request: &Expected, started: Instant) -> Result<Observation, String> {
    let visible = covered(
        &request.subjects,
        &ManagedWtsPrincipals::new()
            .active_principals()
            .map_err(|e| e.to_string())?,
    )?;
    let api = ProductionWindowsApi;
    let mut routes = Vec::with_capacity(request.paths.len());
    if !request.paths.is_empty() {
        let adapters = nrr_platform_windows::win32_ffi::adapters::enumerate_adapter_details()
            .map_err(|e| e.to_string())?;
        for path in &request.paths {
            if started.elapsed() >= TIME_LIMIT {
                return Err("Windows route observation expired".into());
            }
            let mut matching = adapters
                .iter()
                .filter(|link| adapter_binding_matches(&link.info, &path.binding));
            let details = matching.next().ok_or("Windows route binding is missing")?;
            let link = &details.info;
            let index = route_index(path.destination, link.index, details.ipv6_if_index);
            if matching.next().is_some() || !link.oper_status.is_up() || index == 0 {
                return Err("Windows route binding is ambiguous or down".into());
            }
            let luid = api
                .interface_luid_for_index(index)
                .map_err(|e| e.to_string())?;
            let actual = api
                .observe_unbound_route(path.destination)
                .map_err(|e| e.to_string())?;
            let local = match actual.source {
                IpAddr::V4(ip) => link.ipv4_addresses.contains(&ip),
                IpAddr::V6(ip) => link.ipv6_addresses.contains(&ip),
            };
            let prefix = if path.destination.is_ipv4() { 32 } else { 128 };
            if !local
                || actual.destination != path.destination
                || actual.interface_luid.get() != luid
                || actual.interface_index.get() != index
                || actual.route_prefix != (path.destination, prefix)
                || actual.route_metric != path.metric
            {
                return Err(
                    "Windows selected route differs from the pinned host route or current binding"
                        .into(),
                );
            }
            routes.push(actual);
        }
    }
    Ok(Observation { visible, routes })
}

pub(super) fn check(
    conn: &Connection,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
) -> Result<LivePaths, String> {
    check_with_inputs(|| expected(conn, manifest, proposed, false), observe, None)
}

#[cfg(test)]
pub(super) fn check_without_network(
    conn: &Connection,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
) -> Result<LivePaths, String> {
    check_with_inputs(
        || expected(conn, manifest, proposed, false),
        |request, _| {
            assert!(request.paths.is_empty());
            Ok(Observation {
                visible: request.subjects.clone(),
                routes: Vec::new(),
            })
        },
        None,
    )
}

#[cfg(test)]
pub(super) fn paths_for_startup_test(
    conn: &Connection,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
    luid: u64,
) -> Result<LivePaths, String> {
    use std::num::{NonZeroU32, NonZeroU64};

    let request = expected(conn, manifest, proposed, false)?;
    let visible = request.subjects.clone();
    let routes = request
        .paths
        .iter()
        .map(|path| WindowsUnboundRouteObservation {
            destination: path.destination,
            source: if path.destination.is_ipv4() {
                "192.0.2.1".parse().expect("IPv4 source")
            } else {
                "2001:db8:1::1".parse().expect("IPv6 source")
            },
            interface_index: NonZeroU32::new(4).expect("index"),
            interface_luid: NonZeroU64::new(luid).expect("LUID"),
            route_prefix: (
                path.destination,
                if path.destination.is_ipv4() { 32 } else { 128 },
            ),
            next_hop: None,
            next_hop_scope_id: None,
            route_metric: path.metric,
        })
        .collect();
    Ok(LivePaths {
        request,
        observation: Observation { visible, routes },
    })
}

pub(crate) fn check_shared(
    journal: &std::sync::Mutex<Connection>,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
) -> Result<LivePaths, String> {
    check_shared_with_dns(journal, manifest, proposed, None)
}

/// Verify the live service's DNS listener and effective NRPT between fresh
/// WTS and route observations. An early startup has no listener of its own.
pub(crate) fn check_live_mode_b(
    journal: &std::sync::Mutex<Connection>,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
) -> Result<LivePaths, String> {
    check_shared_with_dns(journal, manifest, proposed, Some(dns::check))
}

fn check_shared_with_dns(
    journal: &std::sync::Mutex<Connection>,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
    dns: Option<fn() -> Result<(), String>>,
) -> Result<LivePaths, String> {
    check_with_inputs(
        || {
            let conn = journal
                .lock()
                .map_err(|_| "Windows journal lock unavailable")?;
            expected(&conn, manifest, proposed, dns.is_some())
        },
        observe,
        dns,
    )
}

fn check_with_inputs(
    mut read: impl FnMut() -> Result<Expected, String>,
    observe: impl Fn(&Expected, Instant) -> Result<Observation, String> + Send + 'static,
    dns: Option<fn() -> Result<(), String>>,
) -> Result<LivePaths, String> {
    let request = read()?;
    let (what, budget) = if dns.is_some() {
        ("managed session, route, and DNS readback", LIVE_TIME_LIMIT)
    } else {
        ("managed session and route readback", TIME_LIMIT)
    };
    let before = with_budget(what, budget, move || {
        let verify = || -> Result<Observation, String> {
            let started = Instant::now();
            let first = observe(&request, started)?;
            if started.elapsed() >= TIME_LIMIT {
                return Err("Windows session and route readback expired".into());
            }
            let started = if let Some(check_dns) = dns {
                check_dns()?;
                Instant::now()
            } else {
                started
            };
            if first != observe(&request, started)? || started.elapsed() >= TIME_LIMIT {
                return Err("Windows sessions or routes changed during readback".into());
            }
            Ok(first)
        };
        let observation = verify().map_err(|detail| PlatformError::Transient {
            operation: "managed Windows readback",
            detail,
        })?;
        Ok(LivePaths {
            request,
            observation,
        })
    })
    .map_err(|e| e.to_string())?;
    if before.request != read()? {
        return Err("Windows route bindings changed during readback".into());
    }
    Ok(before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_live_readback_distinguishes_two_valid_sets_of_logged_on_users() {
        let read = |visible: &'static str| {
            check_with_inputs(
                || {
                    Ok(Expected {
                        subjects: BTreeSet::from(["owner".into(), "member".into()]),
                        paths: vec![],
                    })
                },
                move |_, _| {
                    Ok(Observation {
                        visible: BTreeSet::from([visible.into()]),
                        routes: vec![],
                    })
                },
                Some(|| Ok(())),
            )
            .expect("one stable observation")
        };
        assert_ne!(read("owner"), read("member"));
    }

    #[test]
    fn managed_live_readback_requires_dns_for_otherwise_stable_state() {
        let expected = || {
            Ok(Expected {
                subjects: BTreeSet::from(["S-1-5-21-1-2-3-1001".into()]),
                paths: vec![],
            })
        };
        let observe = |request: &Expected, _: Instant| {
            Ok(Observation {
                visible: request.subjects.clone(),
                routes: vec![],
            })
        };
        check_with_inputs(expected, observe, None).expect("startup inventory only");
        assert!(
            check_with_inputs(
                expected,
                observe,
                Some(|| Err("effective NRPT points beyond the listener".into())),
            )
            .is_err(),
            "live managed readback accepted missing DNS evidence"
        );
    }

    #[test]
    fn managed_ipv6_only_link_does_not_require_an_ipv4_index() {
        let v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let v4 = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(route_index(v6, 0, 12), 12);
        assert_eq!(route_index(v6, 9, 12), 12);
        assert_eq!(route_index(v4, 9, 12), 9);
        assert_eq!(route_index(v6, 9, 0), 0);
    }
}
