//! Final read-only checks for a shared DNS answer. The Windows route lookup
//! samples the service's path. Each subject still needs a separate filter pair.
use std::collections::HashSet;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use nrr_platform_api::enforcement::UserPrincipal;
use nrr_platform_api::{RouteEntry, RouteTableRef};
use nrr_storage::managed_policy_transition::MAX_SUBJECTS;

use super::SecondaryRouteCoordinator;
use crate::dns_egress::SecondarySource;
use crate::dns_resolver::MAX_RULE_ANSWER_IPS;

#[cfg(test)]
mod tests;

fn required_tables(users: &[String]) -> Option<HashSet<RouteTableRef>> {
    if users.is_empty() || users.len() > MAX_SUBJECTS {
        return None;
    }
    let mut distinct = HashSet::new();
    let mut tables = HashSet::new();
    for sid in users {
        if sid.len() > 184 || !distinct.insert(sid) {
            return None;
        }
        let principal = UserPrincipal::from_stored(sid).ok()?;
        if !principal.has_valid_os_user_key() {
            return None;
        }
        if nrr_platform_api::types::is_user_account_sid(sid) {
            tables.insert(RouteTableRef::Main);
        } else if principal == UserPrincipal::from_linux_uid(principal.as_unix_uid()?) {
            tables.insert(RouteTableRef::Principal(principal));
        } else {
            return None;
        }
    }
    if tables.len() > 1 && tables.contains(&RouteTableRef::Main) {
        return None;
    }
    Some(tables)
}

fn exact_hosts(
    rows: &[(RouteEntry, Option<bool>)],
    tables: &HashSet<RouteTableRef>,
    addresses: &[IpAddr],
    ipv4_index: u32,
    ipv6_index: u32,
) -> bool {
    let mut seen = HashSet::new();
    for (row, owned) in rows {
        if !row.is_host_route()
            || !addresses.contains(&row.destination)
            || !tables.contains(&row.table)
        {
            continue;
        }
        let index = if row.destination.is_ipv4() {
            ipv4_index
        } else {
            ipv6_index
        };
        if *owned != Some(true)
            || row.interface_index != index
            || !seen.insert((&row.table, row.destination))
        {
            return false;
        }
    }
    seen.len() == tables.len() * addresses.len()
}

impl SecondaryRouteCoordinator {
    /// An acknowledgement from the route writer is insufficient. Verify exact
    /// tracked hosts, selected egress and the link identity on both sides of
    /// the lookup. Stop scheduling work if a slow OS call consumes the budget.
    pub(crate) fn managed_answer_routes_match(
        &self,
        users: &[String],
        addresses: &[IpAddr],
        source: SecondarySource,
        filters_match: impl FnOnce(NonZeroU64) -> bool,
    ) -> Option<NonZeroU64> {
        if addresses.is_empty()
            || addresses.len() > MAX_RULE_ANSWER_IPS
            || addresses
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
        {
            return None;
        }
        let tables = required_tables(users)?;
        // A cutover can retain perfectly matching host routes while replacing
        // the subjects' filters. Never wait behind it or attest during recovery.
        let _writer = self
            .enforcement_writes
            .ordinary_within(Duration::ZERO)
            .ok()?;
        let _pass = self.pass_lock.try_lock().ok()?;
        let started = Instant::now();
        let in_time = || started.elapsed() < Duration::from_millis(250);
        let index = source.interface_index.get();
        let check_v6 =
            tables.contains(&RouteTableRef::Main) && addresses.iter().any(IpAddr::is_ipv6);
        let current_link = || {
            for sid in users {
                if !in_time() || self.resolve_secondary_dns_source(sid)? != source {
                    return None;
                }
            }
            in_time().then_some(())?;
            let luid = NonZeroU64::new(self.api.interface_luid_for_index(index).ok()?)?;
            // The upstream DNS socket uses IPv4 even for an AAAA question.
            // Principal tables use one link index for both families.
            let ipv6_index = if check_v6 {
                in_time().then_some(())?;
                let v6 = self
                    .api
                    .ipv6_index_for_ipv4_link(source.interface_index)
                    .ok()?;
                if !in_time() || self.api.interface_luid_for_index(v6.get()).ok()? != luid.get() {
                    return None;
                }
                v6.get()
            } else {
                index
            };
            Some((luid, ipv6_index))
        };
        let snapshot = || {
            in_time().then_some(())?;
            let rows = self.api.get_ip_forward_table().ok()?;
            self.managed_route_ownership(&rows).ok()
        };
        let (luid, ipv6_index) = current_link()?;
        let before = snapshot()?;
        // Check every subject's filter publication inside the same admission
        // and bracket that read with the route snapshots and link checks.
        if !exact_hosts(before.rows(), &tables, addresses, index, ipv6_index)
            || !in_time()
            || !filters_match(luid)
        {
            return None;
        }
        for table in &tables {
            for &address in addresses {
                in_time().then_some(())?;
                let selected = match table {
                    RouteTableRef::Main => self.api.observe_unbound_egress(address).ok()?,
                    RouteTableRef::Principal(user) => {
                        self.api.observe_principal_egress(address, user).ok()?
                    }
                    RouteTableRef::Tagged(_) => return None,
                };
                if selected != luid {
                    return None;
                }
            }
        }
        (snapshot()? == before && current_link()? == (luid, ipv6_index) && in_time())
            .then_some(luid)
    }
}
