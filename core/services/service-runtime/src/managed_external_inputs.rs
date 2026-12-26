//! Read-only observations for managed-policy planning.
//! These inputs do not attest guard state, VPN endpoints or application
//! attribution. The caller must independently verify those before preparing
//! or releasing a transition.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nrr_platform_api::active_principals::{ActivePrincipalSource, PresentPrincipal};
use nrr_platform_api::adapter_inventory::{AdapterInventory, AdapterInventorySource};
use nrr_platform_api::adapters::AdapterInfo;
use nrr_platform_api::route_table::RouteTablePort;
use nrr_platform_api::RouteEntry;

use crate::fqdn_cache_lookup::{FqdnCacheLookup, FqdnCacheSnapshot};

pub struct SubjectInputs {
    pub presence: PresentPrincipal,
    pub dns: Arc<FqdnCacheSnapshot>,
}

/// Observed source rows, with a monotonic start time. A successful read does
/// not prove OS enforcement or that the source knows every OS login.
pub struct ManagedExternalInputs {
    presence_authority: &'static str,
    subjects: Vec<SubjectInputs>,
    routes: Vec<RouteEntry>,
    adapters: Vec<AdapterInfo>,
    started: Instant,
}

impl ManagedExternalInputs {
    pub fn presence_authority(&self) -> &'static str {
        self.presence_authority
    }

    pub fn subjects(&self) -> &[SubjectInputs] {
        &self.subjects
    }

    pub fn routes(&self) -> &[RouteEntry] {
        &self.routes
    }

    pub fn adapters(&self) -> &[AdapterInfo] {
        &self.adapters
    }

    fn same_inputs(&self, other: &Self) -> bool {
        self.presence_authority == other.presence_authority
            && self.routes == other.routes
            && self.adapters == other.adapters
            && self.subjects.len() == other.subjects.len()
            && self
                .subjects
                .iter()
                .zip(&other.subjects)
                .all(|(a, b)| a.presence == b.presence && a.dns.same_capture_inputs(&b.dns))
    }

    /// Re-read immediately before the caller's next protected step. An
    /// unchanged observation cannot exclude changes between observations.
    pub fn revalidate(
        &self,
        presence: &dyn ActivePrincipalSource,
        dns: &dyn FqdnCacheLookup,
        routes: &dyn RouteTablePort,
        adapters: &dyn AdapterInventorySource,
        max_age: Duration,
    ) -> Result<(), String> {
        if self.started.elapsed() > max_age {
            return Err("managed external inputs expired".into());
        }
        let current = capture(presence, dns, routes, adapters, max_age)?;
        if self.started.elapsed() > max_age || !self.same_inputs(&current) {
            return Err("managed external inputs changed or expired".into());
        }
        Ok(())
    }
}

/// Capture the source-defined principal set and the corresponding scoped DNS
/// answers, routes and observed adapter membership. Unavailable inputs fail.
pub fn capture(
    presence: &dyn ActivePrincipalSource,
    dns: &dyn FqdnCacheLookup,
    routes: &dyn RouteTablePort,
    adapters: &dyn AdapterInventorySource,
    max_age: Duration,
) -> Result<ManagedExternalInputs, String> {
    let first = read_once(presence, dns, routes, adapters)?;
    let second = read_once(presence, dns, routes, adapters)?;
    if first.started.elapsed() > max_age || !first.same_inputs(&second) {
        return Err("managed external inputs changed or expired during capture".into());
    }
    Ok(first)
}

fn read_once(
    presence: &dyn ActivePrincipalSource,
    dns: &dyn FqdnCacheLookup,
    routes: &dyn RouteTablePort,
    adapters: &dyn AdapterInventorySource,
) -> Result<ManagedExternalInputs, String> {
    let started = Instant::now();
    let presence_authority = presence.authority();
    let mut present = presence.present_principals().map_err(|e| e.to_string())?;
    if present.is_empty() || present.len() > 256 {
        return Err("invalid managed capture principal count".into());
    }
    present.sort_by(|a, b| a.principal.as_stored().cmp(b.principal.as_stored()));
    let mut seen = HashSet::new();
    for item in &present {
        if !crate::managed_policy_capture::belongs_to_current_platform(&item.principal)
            || !seen.insert(item.principal.as_stored())
        {
            return Err("invalid or duplicate managed capture principal".into());
        }
    }
    let routes = routes.get_ip_forward_table().map_err(|e| e.to_string())?;
    if routes.len() > 100_000
        || routes.iter().any(|route| {
            route.family().is_none() || route.prefix_length > route.max_prefix_length()
        })
    {
        return Err("invalid route in managed capture".into());
    }
    let adapters = match adapters.read_inventory() {
        AdapterInventory::Complete(rows) => rows,
        AdapterInventory::Partial(_) => return Err("partial adapter inventory".into()),
        AdapterInventory::Unavailable(error) => return Err(error.to_string()),
    };
    let mut indexes = HashSet::new();
    if adapters.len() > 4096
        || adapters
            .iter()
            .any(|adapter| adapter.index == 0 || !indexes.insert(adapter.index))
    {
        return Err("invalid or duplicate adapter index".into());
    }
    let mut subjects = Vec::with_capacity(present.len());
    let mut rows = 0usize;
    for presence in present {
        let snapshot = dns.snapshot_for_managed_capture(presence.principal.as_stored())?;
        rows = rows.saturating_add(snapshot.capture_address_count());
        if rows > 100_000 {
            return Err("managed DNS capture exceeds the aggregate limit".into());
        }
        subjects.push(SubjectInputs {
            presence,
            dns: snapshot,
        });
    }
    Ok(ManagedExternalInputs {
        presence_authority,
        subjects,
        routes,
        adapters,
        started,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_platform_api::active_principals::ActivePrincipalError;
    use nrr_platform_api::windows_api::MockWindowsApi;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn principal(id: u32) -> UserPrincipal {
        use nrr_domain::rules_file::HostPlatform;
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("sid")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    struct Presence(AtomicUsize);
    impl ActivePrincipalSource for Presence {
        fn active_principals(&self) -> Result<Vec<UserPrincipal>, ActivePrincipalError> {
            let id = self.0.fetch_add(1, Ordering::SeqCst) as u32 + 1001;
            Ok(vec![principal(id)])
        }
        fn authority(&self) -> &'static str {
            "test"
        }
    }

    struct ScopedDns;
    impl FqdnCacheLookup for ScopedDns {
        fn ips_for_hostname(&self, _: &str) -> Vec<IpAddr> {
            Vec::new()
        }
        fn hostnames_under_suffix(&self, _: &str, _: usize) -> Vec<String> {
            Vec::new()
        }
        fn snapshot_for_managed_capture(&self, _: &str) -> Result<Arc<FqdnCacheSnapshot>, String> {
            Ok(Arc::new(FqdnCacheSnapshot::empty()))
        }
    }

    struct Inventory;
    impl AdapterInventorySource for Inventory {
        fn read_inventory(&self) -> AdapterInventory {
            AdapterInventory::Complete(Vec::new())
        }
    }

    struct PartialInventory;
    impl AdapterInventorySource for PartialInventory {
        fn read_inventory(&self) -> AdapterInventory {
            AdapterInventory::Partial(Vec::new())
        }
    }

    #[test]
    fn incomplete_inventory_and_unscoped_dns_cannot_be_used() {
        use nrr_platform_api::active_principals::FixedActivePrincipals;
        let presence = FixedActivePrincipals(vec![principal(1001)]);
        let routes = MockWindowsApi::new();
        let age = Duration::from_secs(5);
        assert!(capture(&presence, &ScopedDns, &routes, &PartialInventory, age).is_err());
        assert!(capture(
            &presence,
            &crate::fqdn_cache_lookup::MockFqdnCacheLookup::new(),
            &routes,
            &Inventory,
            age,
        )
        .is_err());
        let snapshot = capture(&presence, &ScopedDns, &routes, &Inventory, age).expect("capture");
        snapshot
            .revalidate(&presence, &ScopedDns, &routes, &Inventory, age)
            .expect("unchanged");
        assert!(snapshot
            .revalidate(&presence, &ScopedDns, &routes, &Inventory, Duration::ZERO)
            .is_err());
    }

    #[test]
    fn changing_principals_during_capture_cannot_be_accepted() {
        let presence = Presence(AtomicUsize::new(0));
        let routes = MockWindowsApi::new();
        let result = capture(
            &presence,
            &ScopedDns,
            &routes,
            &Inventory,
            Duration::from_secs(5),
        );
        assert!(
            result.is_err(),
            "a changing subject set must invalidate capture"
        );
    }
}
