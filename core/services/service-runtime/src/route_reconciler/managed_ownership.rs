//! Read-only reconciliation of route rows with the service's tracked routes.

use std::collections::{HashMap, HashSet};

use nrr_platform_api::route_signature::is_owned_route;
use nrr_platform_api::{RouteEntry, RouteTableRef};

use super::{route_key, SecondaryRouteReconciler};

const MAX_MANAGED_ROUTE_ROWS: usize = 100_000;

/// A point-in-time comparison with the reconciler's ownership ledger.
/// This is correlation evidence, not proof of the route's creator in the OS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRouteOwnership {
    writes: u64,
    rows: Vec<(RouteEntry, Option<bool>)>,
}

impl ManagedRouteOwnership {
    /// Rows retain the exact order and spelling of the supplied OS reading.
    pub fn rows(&self) -> &[(RouteEntry, Option<bool>)] {
        &self.rows
    }
}

impl SecondaryRouteReconciler {
    /// Compare a complete live table with our ledger without changing either.
    /// Refuse a busy or poisoned ledger and any ambiguous or stale ownership.
    /// Re-read both the table and this evidence before using a candidate.
    pub fn managed_route_ownership(
        &self,
        rows: &[RouteEntry],
    ) -> Result<ManagedRouteOwnership, String> {
        let owned = self
            .owned
            .try_lock()
            .map_err(|_| "managed route ledger unavailable")?;
        let rows = reconcile_ownership(rows, &owned.routes)?;
        Ok(ManagedRouteOwnership {
            writes: self.write_count(),
            rows,
        })
    }
}

fn reconcile_ownership(
    rows: &[RouteEntry],
    tracked: &[RouteEntry],
) -> Result<Vec<(RouteEntry, Option<bool>)>, String> {
    if rows.len() > MAX_MANAGED_ROUTE_ROWS || tracked.len() > MAX_MANAGED_ROUTE_ROWS {
        return Err("managed route inventory exceeds its limit".into());
    }
    let mut ledger = HashMap::with_capacity(tracked.len());
    for route in tracked {
        if ledger.insert(route_key(route), route.metric).is_some() {
            return Err("duplicate managed route ledger entry".into());
        }
    }
    let mut seen = HashSet::with_capacity(rows.len());
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let key = route_key(row);
        if !seen.insert(key.clone()) {
            return Err("ambiguous managed route table entry".into());
        }
        let owned = match ledger.remove(&key) {
            Some(metric) if metric == row.metric => true,
            Some(_) => return Err("managed route metric changed".into()),
            None if row.is_ours || is_owned_route(row) => {
                return Err("signed route is absent from the managed ledger".into());
            }
            None if row.table != RouteTableRef::Main => {
                return Err("untracked managed routing table ownership is unknown".into());
            }
            None => {
                result.push((row.clone(), None));
                continue;
            }
        };
        result.push((row.clone(), Some(owned)));
    }
    if !ledger.is_empty() {
        return Err("tracked managed route is missing from the live table".into());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(last: u8) -> RouteEntry {
        RouteEntry {
            destination: std::net::Ipv4Addr::new(192, 0, 2, last).into(),
            prefix_length: 32,
            next_hop: std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
            interface_index: 7,
            metric: 5,
            is_ours: false,
            table: Default::default(),
        }
    }

    #[test]
    fn managed_route_ownership_requires_live_exact_tracked_rows() {
        let tracked = route(2);
        let foreign = RouteEntry {
            metric: 80,
            ..route(3)
        };
        let rows = [tracked.clone(), foreign.clone()];
        let result =
            reconcile_ownership(&rows, std::slice::from_ref(&tracked)).expect("reconciled");
        assert_eq!(result, vec![(tracked.clone(), Some(true)), (foreign, None)]);
        let changed = RouteEntry {
            next_hop: std::net::Ipv4Addr::new(192, 0, 2, 9).into(),
            ..tracked.clone()
        };
        assert!(reconcile_ownership(&[changed], &[tracked]).is_err());
    }

    #[test]
    fn managed_route_ownership_refuses_ambiguous_or_untracked_signed_rows() {
        let tracked = route(2);
        assert!(reconcile_ownership(
            &[tracked.clone(), tracked.clone()],
            std::slice::from_ref(&tracked)
        )
        .is_err());
        assert!(reconcile_ownership(std::slice::from_ref(&tracked), &[]).is_err());
        assert!(reconcile_ownership(&[], &[tracked.clone(), tracked]).is_err());
    }

    #[test]
    fn managed_route_ownership_refuses_untracked_non_main_tables() {
        let untracked = RouteEntry {
            table: nrr_platform_api::RouteTableRef::Tagged(123),
            metric: 80,
            ..route(2)
        };
        assert!(reconcile_ownership(&[untracked], &[]).is_err());
    }
}
