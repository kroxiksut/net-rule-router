//! Bind a capture attester to the live route table and the service's ledger.

use nrr_platform_api::route_table::RouteTablePort;
use nrr_platform_api::RouteEntry;

use super::{AttestedInputs, CaptureAttester, Observations};
use crate::route_coordinator::SecondaryRouteCoordinator;
use crate::route_reconciler::ManagedRouteOwnership;

/// Adds route-ledger checks to an attester for the remaining phase facts.
/// The inner attester must independently establish those facts and the
/// previous/proposed route-table owner. Unknown ledger rows still require
/// independent ownership evidence from the inner attester.
pub struct RouteCheckedAttester<'a, A> {
    inner: &'a A,
    coordinator: &'a SecondaryRouteCoordinator,
    routes: &'a dyn RouteTablePort,
}

pub struct RouteCheckedEvidence<E> {
    routes: ManagedRouteOwnership,
    inner: E,
}

impl<'a, A: CaptureAttester> RouteCheckedAttester<'a, A> {
    pub fn new(
        inner: &'a A,
        coordinator: &'a SecondaryRouteCoordinator,
        routes: &'a dyn RouteTablePort,
    ) -> Self {
        Self {
            inner,
            coordinator,
            routes,
        }
    }

    fn read_routes(
        &self,
        observations: &Observations<'_>,
    ) -> Result<ManagedRouteOwnership, String> {
        let current = self
            .routes
            .get_ip_forward_table()
            .map_err(|e| e.to_string())?;
        if current != observations.external.routes() {
            return Err("managed route table changed during attestation".into());
        }
        self.coordinator.managed_route_ownership(&current)
    }
}

impl<A: CaptureAttester> CaptureAttester for RouteCheckedAttester<'_, A> {
    type Evidence = RouteCheckedEvidence<A::Evidence>;

    fn capture(
        &self,
        observations: &Observations<'_>,
    ) -> Result<(AttestedInputs, Self::Evidence), String> {
        let routes = self.read_routes(observations)?;
        let (mut inputs, inner) = self.inner.capture(observations)?;
        inputs.machine.route_ownership =
            merge_ownership(routes.rows(), inputs.machine.route_ownership)?;
        Ok((inputs, RouteCheckedEvidence { routes, inner }))
    }

    fn revalidate(
        &self,
        observations: &Observations<'_>,
        evidence: &Self::Evidence,
    ) -> Result<(), String> {
        self.inner.revalidate(observations, &evidence.inner)?;
        if self.read_routes(observations)? != evidence.routes {
            return Err("managed route ownership changed during attestation".into());
        }
        Ok(())
    }
}

fn merge_ownership(
    tracked: &[(RouteEntry, Option<bool>)],
    independently_attested: Vec<(RouteEntry, Option<bool>)>,
) -> Result<Vec<(RouteEntry, Option<bool>)>, String> {
    if tracked.len() != independently_attested.len() {
        return Err("managed route ownership does not cover the live table".into());
    }
    tracked
        .iter()
        .zip(independently_attested)
        .map(|((expected, local), (row, independent))| {
            if expected != &row || matches!((local, independent), (Some(a), Some(b)) if *a != b) {
                return Err("managed route ownership evidence disagrees".into());
            }
            Ok((row, local.or(independent)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_route_merge_preserves_unknown_and_rejects_conflicting_evidence() {
        let row = RouteEntry {
            destination: std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
            prefix_length: 32,
            next_hop: std::net::Ipv4Addr::UNSPECIFIED.into(),
            interface_index: 7,
            metric: 80,
            is_ours: false,
            table: Default::default(),
        };
        assert_eq!(
            merge_ownership(&[(row.clone(), None)], vec![(row.clone(), None)]),
            Ok(vec![(row.clone(), None)])
        );
        assert!(merge_ownership(
            &[(row.clone(), Some(true))],
            vec![(row.clone(), Some(false))]
        )
        .is_err());
        assert_eq!(
            merge_ownership(&[(row.clone(), None)], vec![(row.clone(), Some(false))]),
            Ok(vec![(row, Some(false))])
        );
    }
}
