//! Read-only observations for managed-policy planning.
//! These inputs do not attest guard state, VPN endpoints or application
//! attribution. The caller must independently verify those before preparing
//! or releasing a transition.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::active_principals::{ActivePrincipalSource, PresentPrincipal};
use nrr_platform_api::adapter_inventory::{AdapterInventory, AdapterInventorySource};
use nrr_platform_api::adapters::AdapterInfo;
use nrr_platform_api::route_table::RouteTablePort;
use nrr_platform_api::RouteEntry;

use crate::fqdn_cache_lookup::{FqdnCacheLookup, FqdnCacheSnapshot};

pub struct SubjectInputs {
    /// The subject of the independently requested policy and DNS read.
    /// This does not imply a live login.
    pub principal: UserPrincipal,
    pub dns: Arc<FqdnCacheSnapshot>,
}

/// Observed source rows, with a monotonic start time. A successful read does
/// not prove OS enforcement or that the source knows every OS login.
pub struct ManagedExternalInputs {
    presence_authority: &'static str,
    observed_presence: Vec<PresentPrincipal>,
    scope: Option<Vec<UserPrincipal>>,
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

    pub fn observed_presence(&self) -> &[PresentPrincipal] {
        &self.observed_presence
    }

    pub fn routes(&self) -> &[RouteEntry] {
        &self.routes
    }

    pub fn adapters(&self) -> &[AdapterInfo] {
        &self.adapters
    }

    fn same_inputs(&self, other: &Self) -> bool {
        self.presence_authority == other.presence_authority
            && self.observed_presence == other.observed_presence
            && self.scope == other.scope
            && self.routes == other.routes
            && self.adapters == other.adapters
            && self.subjects.len() == other.subjects.len()
            && self
                .subjects
                .iter()
                .zip(&other.subjects)
                .all(|(a, b)| a.principal == b.principal && a.dns.same_capture_inputs(&b.dns))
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
        let current = match self.scope.as_deref() {
            Some(subjects) => {
                capture_for_subjects(presence, dns, routes, adapters, subjects, max_age)?
            }
            None => capture(presence, dns, routes, adapters, max_age)?,
        };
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
    capture_scoped(presence, dns, routes, adapters, None, max_age)
}

/// Read DNS for the independently established affected subjects, including
/// subjects without a current login. Presence remains a separate observation.
/// The caller must validate the supplied scope against its independent census.
pub fn capture_for_subjects(
    presence: &dyn ActivePrincipalSource,
    dns: &dyn FqdnCacheLookup,
    routes: &dyn RouteTablePort,
    adapters: &dyn AdapterInventorySource,
    subjects: &[UserPrincipal],
    max_age: Duration,
) -> Result<ManagedExternalInputs, String> {
    if subjects.is_empty() || subjects.len() > 256 {
        return Err("invalid managed capture subject count".into());
    }
    let mut scope = subjects.to_vec();
    scope.sort_by(|a, b| a.as_stored().cmp(b.as_stored()));
    if scope
        .iter()
        .any(|p| !crate::managed_policy_capture::belongs_to_current_platform(p))
        || scope.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err("invalid or duplicate managed capture subject".into());
    }
    capture_scoped(presence, dns, routes, adapters, Some(&scope), max_age)
}

fn capture_scoped(
    presence: &dyn ActivePrincipalSource,
    dns: &dyn FqdnCacheLookup,
    routes: &dyn RouteTablePort,
    adapters: &dyn AdapterInventorySource,
    scope: Option<&[UserPrincipal]>,
    max_age: Duration,
) -> Result<ManagedExternalInputs, String> {
    let first = read_once(presence, dns, routes, adapters, scope)?;
    let second = read_once(presence, dns, routes, adapters, scope)?;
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
    scope: Option<&[UserPrincipal]>,
) -> Result<ManagedExternalInputs, String> {
    let started = Instant::now();
    let presence_authority = presence.authority();
    let mut present = presence.present_principals().map_err(|e| e.to_string())?;
    if (scope.is_none() && present.is_empty()) || present.len() > 256 {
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
    let principals: Vec<_> = match scope {
        Some(scope) => scope.to_vec(),
        None => present.iter().map(|p| p.principal.clone()).collect(),
    };
    let mut subjects = Vec::with_capacity(principals.len());
    let mut rows = 0usize;
    for principal in principals {
        let snapshot = dns.snapshot_for_managed_capture(principal.as_stored())?;
        if !snapshot.is_managed_capture_for(principal.as_stored()) {
            return Err("managed DNS snapshot does not match the requested subject".into());
        }
        rows = rows.saturating_add(snapshot.capture_address_count());
        if rows > 100_000 {
            return Err("managed DNS capture exceeds the aggregate limit".into());
        }
        subjects.push(SubjectInputs {
            principal,
            dns: snapshot,
        });
    }
    Ok(ManagedExternalInputs {
        presence_authority,
        observed_presence: present,
        scope: scope.map(<[UserPrincipal]>::to_vec),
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
        fn snapshot_for_managed_capture(
            &self,
            principal: &str,
        ) -> Result<Arc<FqdnCacheSnapshot>, String> {
            Ok(crate::fqdn_cache_lookup::empty_managed_snapshot(principal))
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
    fn managed_capture_refuses_a_replayed_or_unattributed_dns_snapshot() {
        use nrr_platform_api::active_principals::FixedActivePrincipals;

        struct Replay(Arc<FqdnCacheSnapshot>);
        impl FqdnCacheLookup for Replay {
            fn ips_for_hostname(&self, _: &str) -> Vec<IpAddr> {
                Vec::new()
            }
            fn hostnames_under_suffix(&self, _: &str, _: usize) -> Vec<String> {
                Vec::new()
            }
            fn snapshot_for_managed_capture(
                &self,
                _: &str,
            ) -> Result<Arc<FqdnCacheSnapshot>, String> {
                Ok(Arc::clone(&self.0))
            }
        }

        let first = principal(1001);
        let second = principal(1002);
        let presence = FixedActivePrincipals(vec![first.clone(), second.clone()]);
        let capture_for = |snapshot| {
            capture_for_subjects(
                &presence,
                &Replay(snapshot),
                &MockWindowsApi::new(),
                &Inventory,
                std::slice::from_ref(&second),
                Duration::from_secs(5),
            )
        };
        let read = |user: &UserPrincipal| {
            ScopedDns
                .snapshot_for_managed_capture(user.as_stored())
                .expect("scoped DNS read")
        };
        assert!(capture_for(read(&second)).is_ok());
        assert!(capture_for(Arc::new(read(&second).scoped_to(&[]))).is_err());
        assert!(capture_for(read(&first)).is_err());
        assert!(capture_for(Arc::new(FqdnCacheSnapshot::empty())).is_err());
    }

    #[test]
    fn scoped_capture_keeps_departed_subjects_without_including_unrelated_logins() {
        use nrr_platform_api::active_principals::FixedActivePrincipals;
        let presence = FixedActivePrincipals(vec![principal(1002)]);
        let routes = MockWindowsApi::new();
        let requested = [principal(1001)];
        let snapshot = capture_for_subjects(
            &presence,
            &ScopedDns,
            &routes,
            &Inventory,
            &requested,
            Duration::from_secs(5),
        )
        .expect("independently scoped capture");
        assert_eq!(snapshot.subjects().len(), 1);
        assert_eq!(snapshot.subjects()[0].principal, requested[0]);
        assert_eq!(
            snapshot.observed_presence(),
            &[PresentPrincipal::bare(principal(1002))]
        );
        snapshot
            .revalidate(
                &presence,
                &ScopedDns,
                &routes,
                &Inventory,
                Duration::from_secs(5),
            )
            .expect("unchanged scope and presence");
        let changed = FixedActivePrincipals(vec![principal(1003)]);
        assert!(snapshot
            .revalidate(
                &changed,
                &ScopedDns,
                &routes,
                &Inventory,
                Duration::from_secs(5)
            )
            .is_err());
    }

    #[test]
    fn scoped_capture_rejects_duplicate_or_foreign_subjects() {
        use nrr_domain::rules_file::HostPlatform;
        use nrr_platform_api::active_principals::FixedActivePrincipals;
        let presence = FixedActivePrincipals(vec![]);
        let routes = MockWindowsApi::new();
        let duplicate = [principal(1001), principal(1001)];
        assert!(capture_for_subjects(
            &presence,
            &ScopedDns,
            &routes,
            &Inventory,
            &duplicate,
            Duration::from_secs(5)
        )
        .is_err());
        let foreign = match HostPlatform::compiled() {
            HostPlatform::Windows => UserPrincipal::from_linux_uid(1001),
            HostPlatform::Linux | HostPlatform::MacOS => {
                UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("SID")
            }
        };
        assert!(capture_for_subjects(
            &presence,
            &ScopedDns,
            &routes,
            &Inventory,
            &[foreign],
            Duration::from_secs(5)
        )
        .is_err());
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
