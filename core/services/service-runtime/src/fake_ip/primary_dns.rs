//! A query made on behalf of a verified flow, after the relay selected Primary.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nrr_platform_api::dns::{AddressFamily, SystemDnsServersPort};
use nrr_platform_api::hosts_file::{HostsFileReader, OsHostsFileReader};
use nrr_storage::managed_policy_transition::{
    ManagedPolicyRecoveryState, ManagedPolicyTransitionRepository,
};
use rusqlite::Connection;

use crate::dns_egress::{global_dns_via_secondary, PrincipalSourceLookup};
use crate::dns_resolver::ScopedFakeIpAnswerer;
use crate::dns_resolver_ports::{
    resolve_owner_primary_v4, resolve_secondary_for_owner, PrimaryDnsPath,
};
use crate::route_coordinator::SecondaryRouteCoordinator;

use super::production_ports::ServedPrincipalsFn;
use super::RuleBookRouteSelector;

pub struct OwnerPrimaryDns {
    pub settings: Arc<Mutex<Connection>>,
    pub routes: Arc<RuleBookRouteSelector>,
    pub served: ServedPrincipalsFn,
    pub coordinator: Arc<SecondaryRouteCoordinator>,
    pub servers: Arc<dyn SystemDnsServersPort>,
    pub tunnel_source: Arc<PrincipalSourceLookup>,
    pub answerer: ScopedFakeIpAnswerer,
}

impl OwnerPrimaryDns {
    fn managed_mode(&self) -> Option<bool> {
        let conn = self.settings.lock().ok()?;
        match ManagedPolicyTransitionRepository::new(&conn)
            .recovery_state()
            .ok()?
        {
            ManagedPolicyRecoveryState::Stable(snapshot) => Some(snapshot.enabled()),
            _ => None,
        }
    }

    fn allowed(&self, hostname: &str, sid: &str, tunnel_dns: bool) -> bool {
        self.managed_mode() == Some(false)
            && global_dns_via_secondary().load(Ordering::Relaxed) == tunnel_dns
            && (self.served)().iter().any(|s| s.eq_ignore_ascii_case(sid))
            && self.routes.current_primary(sid, hostname)
    }

    fn primary_path(&self, hostname: &str, sid: &str) -> Option<PrimaryDnsPath> {
        if !self.allowed(hostname, sid, false) {
            return None;
        }
        let (interface, source) = self.coordinator.resolve_primary_dns_source(sid)?;
        let server = self
            .servers
            .upstream_candidates_v4_per_link_within(Duration::from_millis(250))
            .into_iter()
            .find(|c| {
                c.interface_index == Some(interface.get())
                    && !c.server.is_unspecified()
                    && !c.server.is_loopback()
                    && !c.server.is_multicast()
                    && !c.server.is_broadcast()
                    && c.server != source
            })?
            .server;
        Some(PrimaryDnsPath {
            source,
            interface,
            server,
        })
    }

    /// A stable managed policy keeps its existing resolver. A failed independent
    /// lookup returns an empty answer; it must never fall back to shared DNS.
    pub fn lookup(self: &Arc<Self>, hostname: &str, sid: &str) -> Option<Vec<std::net::IpAddr>> {
        if self.managed_mode() == Some(true) {
            return None;
        }
        let tunnel_dns = global_dns_via_secondary().load(Ordering::Relaxed);
        if !self.allowed(hostname, sid, tunnel_dns) {
            return Some(Vec::new());
        }
        let hosts = OsHostsFileReader::new();
        let read = Arc::clone(self);
        let name = hostname.to_owned();
        let owner = sid.to_owned();
        let answer = if tunnel_dns {
            // The DNS setting is independent of the TCP route. Even here only
            // this SID may supply the tunnel, and failure never retries on Wi-Fi.
            resolve_secondary_for_owner(
                hostname,
                AddressFamily::Ipv4,
                sid,
                Arc::new(move |sid| {
                    if sid != owner || !read.allowed(&name, sid, true) {
                        return None;
                    }
                    (read.tunnel_source)(sid)
                }),
                &hosts,
            )
        } else if let Some(address) = hosts.lookup(hostname).and_then(|pin| pin.address_of(false)) {
            Some(nrr_platform_api::dns::ResolvedRecord {
                canonical_hostname: hostname.to_owned(),
                addresses: vec![address],
                ttl_seconds: None,
            })
        } else {
            resolve_owner_primary_v4(hostname, Arc::new(move || read.primary_path(&name, &owner)))
        };
        Some(
            answer
                .filter(|r| {
                    self.allowed(hostname, sid, tunnel_dns)
                        && self.answerer.accepts_dial_answer(hostname, &r.addresses)
                })
                .map(|r| r.addresses)
                .unwrap_or_default(),
        )
    }
}
