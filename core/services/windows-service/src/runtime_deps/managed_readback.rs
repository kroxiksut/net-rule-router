//! Read-only checks around the native inventory. WTS enumerates visible sessions,
//! and IP Helper observes the service's compartment. Neither is packet evidence.

use super::boot_budgets::with_budget;
use nrr_domain::{enforcement_mode::EnforcementMode, user_principal::UserPrincipal};
use nrr_platform_api::{
    active_principals::ActivePrincipalSource,
    enforcement::{DstMatch, EgressRef, EnforcementPlan, PrecedenceClass, RouteTableRef, Verdict},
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
    destination: IpAddr,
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
                destination,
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
) -> Result<(), String> {
    check_with_inputs(|| expected(conn, manifest, proposed, false), observe, None)
}

pub(crate) fn check_shared(
    journal: &std::sync::Mutex<Connection>,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
) -> Result<(), String> {
    check_shared_with_dns(journal, manifest, proposed, None)
}

/// Verify the live service's DNS listener and effective NRPT between fresh
/// WTS and route observations. An early startup has no listener of its own.
pub(crate) fn check_live_mode_b(
    journal: &std::sync::Mutex<Connection>,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
) -> Result<(), String> {
    check_shared_with_dns(journal, manifest, proposed, Some(dns::check))
}

fn check_shared_with_dns(
    journal: &std::sync::Mutex<Connection>,
    manifest: &ManagedTransitionManifest,
    proposed: bool,
    dns: Option<fn() -> Result<(), String>>,
) -> Result<(), String> {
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
) -> Result<(), String> {
    let request = read()?;
    let (what, budget) = if dns.is_some() {
        ("managed session, route, and DNS readback", LIVE_TIME_LIMIT)
    } else {
        ("managed session and route readback", TIME_LIMIT)
    };
    let before = with_budget(what, budget, move || {
        let verify = || -> Result<(), String> {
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
            Ok(())
        };
        verify().map_err(|detail| PlatformError::Transient {
            operation: "managed Windows readback",
            detail,
        })?;
        Ok(request)
    })
    .map_err(|e| e.to_string())?;
    if before != read()? {
        return Err("Windows route bindings changed during readback".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
