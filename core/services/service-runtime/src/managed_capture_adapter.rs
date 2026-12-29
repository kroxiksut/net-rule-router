//! Read-only capture and manifest preparation. This does not acquire a guard
//! or make capture atomic with kernel state.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_platform_api::active_principals::ActivePrincipalSource;
use nrr_platform_api::adapter_inventory::AdapterInventorySource;
use nrr_platform_api::route_table::RouteTablePort;
use nrr_platform_api::tunnel_endpoints::TunnelEndpointSource;
use nrr_storage::managed_policy_transition::ManagedTransitionManifest;
use rusqlite::Connection;

use crate::fqdn_cache_lookup::FqdnCacheLookup;
use crate::managed_external_inputs::{self, ManagedExternalInputs};
use crate::managed_policy_capture::{
    self, CaptureSubject, ConfigurationInputs, ManagedPolicyDbCapture,
};
use crate::managed_policy_manifest::{self, AttestedMachineInputs, AttestedSubjectInputs};
use crate::production_principal_plan::ProductionPrincipalPlanSource;

mod live_census;
mod local_tracking;
mod phase_facts;
mod reconciliation;
mod route_checked;
mod subject_census;
pub use live_census::{
    KernelSubjectInventory, ManagedKernelSubjectSource, ReconciledManagedCensus,
};
pub use local_tracking::reconcile_local_tracking;
pub use phase_facts::{
    observe_unchanged_secondary_interfaces, read_unchanged_phase_facts, UnchangedPhaseFacts,
};
pub use reconciliation::{reconcile, SubjectInventory};
pub use route_checked::{RouteCheckedAttester, RouteCheckedEvidence};
pub use subject_census::{AffectedPolicyCensus, ManagedSubjectCensus};

const MAX_KERNEL_PEERS: usize = 4096;

pub struct CapturePorts<'a> {
    pub presence: &'a dyn ActivePrincipalSource,
    pub dns: &'a dyn FqdnCacheLookup,
    pub route_table: &'a dyn RouteTablePort,
    pub adapters: &'a dyn AdapterInventorySource,
    pub kernel_tunnels: &'a dyn TunnelEndpointSource,
}

pub struct CaptureRequest<'a> {
    pub connection: &'a Connection,
    pub expected: &'a ManagedPolicySnapshot,
    pub proposed: &'a ManagedPolicyConfiguration,
    /// Resolver addresses are supplied from independently attested inputs.
    /// Cache absence alone cannot provide these.
    pub subjects: &'a [CaptureSubject],
    pub doh_lockdown_forced: bool,
    pub max_age: Duration,
}

impl CaptureRequest<'_> {
    fn read_db(&self) -> Result<ManagedPolicyDbCapture, String> {
        managed_policy_capture::capture(
            self.connection,
            self.expected,
            self.proposed,
            self.subjects,
            self.doh_lockdown_forced,
        )
    }
}

/// Evidence for the external attester. A scoped DNS cache is an observation,
/// not a resolver census. Kernel peers cover only the reporting backend.
pub struct Observations<'a> {
    pub database: &'a ManagedPolicyDbCapture,
    pub external: &'a ManagedExternalInputs,
    pub kernel_peers: &'a [IpAddr],
}

pub struct AttestedInputs {
    pub subjects: Vec<AttestedSubjectInputs>,
    pub machine: AttestedMachineInputs,
}

/// Snapshot ports cannot determine complete route ownership, route-table
/// owners, VPN gateway coverage, or the effective DNS path.
pub trait CaptureAttester {
    /// Evidence that binds the independently observed facts returned alongside it.
    type Evidence;

    fn capture(
        &self,
        observations: &Observations<'_>,
    ) -> Result<(AttestedInputs, Self::Evidence), String>;

    /// Independently reobserve the facts bound to this evidence. Drift,
    /// unsupported facts and failed reads must all return an error.
    fn revalidate(
        &self,
        observations: &Observations<'_>,
        evidence: &Self::Evidence,
    ) -> Result<(), String>;
}

/// Assemble a candidate with a bounded observation age. Reads and the
/// attester must impose their own operation deadlines. A successful return
/// neither binds later journal writes to these reads nor proves enforcement.
pub fn capture_manifest(
    ports: CapturePorts<'_>,
    request: CaptureRequest<'_>,
    planner: &ProductionPrincipalPlanSource,
    attester: &impl CaptureAttester,
    census: &impl ManagedSubjectCensus,
) -> Result<ManagedTransitionManifest, String> {
    let started = Instant::now();
    let affected = census.read_affected(request.expected, request.proposed)?;
    let requested: Vec<_> = request
        .subjects
        .iter()
        .map(|s| s.principal.clone())
        .collect();
    if !affected.matches_capture(request.subjects, &requested) {
        return Err("managed capture subjects differ from independent affected census".into());
    }
    let kernel_peers = read_kernel_peers(ports.kernel_tunnels)?;
    let external = managed_external_inputs::capture_for_subjects(
        ports.presence,
        ports.dns,
        ports.route_table,
        ports.adapters,
        &requested,
        request.max_age,
    )?;
    let observed: Vec<_> = external
        .subjects()
        .iter()
        .map(|s| s.principal.clone())
        .collect();
    if !affected.matches_capture(request.subjects, &observed) {
        return Err("managed capture subjects differ from independent affected census".into());
    }
    let database = request.read_db()?;
    check_age(started, request.max_age)?;
    let observations = Observations {
        database: &database,
        external: &external,
        kernel_peers: &kernel_peers,
    };
    let (attested, evidence) = attester.capture(&observations)?;
    check_phase_peers(&kernel_peers, &attested.subjects)?;
    let manifest = managed_policy_manifest::assemble(
        planner,
        &database,
        &external,
        attested.subjects,
        attested.machine,
    )?;
    check_age(started, request.max_age)?;
    external.revalidate(
        ports.presence,
        ports.dns,
        ports.route_table,
        ports.adapters,
        request.max_age,
    )?;
    if read_kernel_peers(ports.kernel_tunnels)? != kernel_peers {
        return Err("managed kernel tunnel peers changed during capture".into());
    }
    finish_capture(
        started,
        request.max_age,
        manifest,
        || {
            attester.revalidate(&observations, &evidence)?;
            affected.revalidate(census, request.expected, request.proposed)
        },
        || {
            if !same_database(&database, &request.read_db()?) {
                return Err("managed database inputs changed during capture".into());
            }
            Ok(())
        },
    )
}

fn finish_capture<T>(
    started: Instant,
    max_age: Duration,
    candidate: T,
    revalidate_attestation: impl FnOnce() -> Result<(), String>,
    revalidate_database: impl FnOnce() -> Result<(), String>,
) -> Result<T, String> {
    check_age(started, max_age)?;
    revalidate_attestation()?;
    revalidate_database()?;
    check_age(started, max_age)?;
    Ok(candidate)
}

fn read_kernel_peers(source: &dyn TunnelEndpointSource) -> Result<Vec<IpAddr>, String> {
    let mut peers = source
        .tunnel_endpoints_complete()
        .map_err(|error| format!("managed kernel tunnel peers are unavailable: {error}"))?;
    if peers.len() > MAX_KERNEL_PEERS || peers.iter().any(invalid_peer) {
        return Err("invalid or excessive managed kernel tunnel peers".into());
    }
    peers.sort_unstable();
    peers.dedup();
    Ok(peers)
}

fn invalid_peer(address: &IpAddr) -> bool {
    address.is_unspecified() || address.is_loopback() || address.is_multicast()
}

fn check_phase_peers(peers: &[IpAddr], subjects: &[AttestedSubjectInputs]) -> Result<(), String> {
    if subjects.len() > nrr_storage::managed_policy_transition::MAX_SUBJECTS {
        return Err("too many attested managed subjects".into());
    }
    for subject in subjects {
        for phase in [subject.previous.as_ref(), subject.proposed.as_ref()] {
            let phase = phase.ok_or("managed phase tunnel facts are unavailable")?;
            let servers = &phase.facts.known_tunnel_servers;
            if servers.len() > MAX_KERNEL_PEERS || servers.iter().any(invalid_peer) {
                return Err("invalid or excessive attested managed tunnel servers".into());
            }
            let servers: BTreeSet<_> = servers.iter().copied().collect();
            if peers.iter().any(|peer| !servers.contains(peer)) {
                return Err("managed phase tunnel facts omit an observed kernel peer".into());
            }
        }
    }
    Ok(())
}

fn same_database(before: &ManagedPolicyDbCapture, after: &ManagedPolicyDbCapture) -> bool {
    before.expected == after.expected
        && before.books_stamp == after.books_stamp
        && before.subjects.len() == after.subjects.len()
        && before.subjects.iter().zip(&after.subjects).all(|(a, b)| {
            a.principal == b.principal
                && same_configuration(&a.previous, &b.previous)
                && same_configuration(&a.proposed, &b.proposed)
        })
}

fn same_configuration(before: &ConfigurationInputs, after: &ConfigurationInputs) -> bool {
    before.effective_principal == after.effective_principal
        && before.book_owner == after.book_owner
        && before.revision_id == after.revision_id
        && before.rules == after.rules
        && before.rules_are_baseline == after.rules_are_baseline
        && before.policy == after.policy
}

fn check_age(started: Instant, max_age: Duration) -> Result<(), String> {
    if started.elapsed() > max_age {
        return Err("managed manifest inputs expired during capture".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_platform_api::enforcement::ChannelAvailability;
    use nrr_platform_api::PlatformError;

    use crate::managed_policy_manifest::AttestedPhaseInputs;
    use crate::production_principal_plan::SuppliedPlanFacts;

    struct ObservedEmpty;
    impl TunnelEndpointSource for ObservedEmpty {
        fn tunnel_endpoints(&self) -> Vec<IpAddr> {
            Vec::new()
        }

        fn tunnel_endpoints_complete(&self) -> Result<Vec<IpAddr>, PlatformError> {
            Ok(Vec::new())
        }
    }

    struct LegacyEmpty;
    impl TunnelEndpointSource for LegacyEmpty {
        fn tunnel_endpoints(&self) -> Vec<IpAddr> {
            Vec::new()
        }
    }

    #[test]
    fn managed_capture_distinguishes_unsupported_peers_from_observed_absence() {
        assert!(read_kernel_peers(&LegacyEmpty).is_err());
        assert_eq!(read_kernel_peers(&ObservedEmpty), Ok(Vec::new()));
    }

    #[test]
    fn managed_capture_refuses_a_proposed_phase_that_omits_a_kernel_peer() {
        let principal = UserPrincipal::from_linux_uid(1001);
        let peer = "192.0.2.1".parse().expect("peer address");
        let phase = |known_tunnel_servers| AttestedPhaseInputs {
            availability: ChannelAvailability::default(),
            facts: SuppliedPlanFacts {
                principal: principal.clone(),
                known_tunnel_servers,
                confirmed_vpn_gateways: Vec::new(),
                service_account_dns: None,
                dns_via_secondary: None,
                local_networks: None,
            },
        };
        let omitted = AttestedSubjectInputs {
            principal: principal.clone(),
            previous: Some(phase(vec![peer])),
            proposed: Some(phase(Vec::new())),
        };
        assert!(check_phase_peers(&[peer], &[omitted]).is_err());
        let covering = AttestedSubjectInputs {
            principal: principal.clone(),
            previous: Some(phase(vec![peer])),
            proposed: Some(phase(vec![peer])),
        };
        assert!(check_phase_peers(&[peer], &[covering]).is_ok());
    }

    #[test]
    fn managed_capture_refuses_a_database_revision_change_with_the_same_book_stamp() {
        let captured = |revision| ManagedPolicyDbCapture {
            expected: ManagedPolicySnapshot::new(ManagedPolicyConfiguration::default(), revision),
            subjects: Vec::new(),
            books_stamp: 7,
        };
        assert!(same_database(&captured(1), &captured(1)));
        assert!(!same_database(&captured(1), &captured(2)));
    }

    #[test]
    fn managed_capture_discards_a_candidate_when_final_attestation_fails() {
        let started = Instant::now();
        let max_age = Duration::from_secs(60);
        for error in ["route owner changed", "effective DNS path unavailable"] {
            assert_eq!(
                finish_capture(
                    started,
                    max_age,
                    "candidate",
                    || Err(error.into()),
                    || Ok(())
                ),
                Err(error.into())
            );
        }
        assert_eq!(
            finish_capture(started, max_age, "candidate", || Ok(()), || Ok(())),
            Ok("candidate")
        );
    }

    #[test]
    fn managed_capture_refuses_an_expired_candidate_without_rechecking_opaque_facts() {
        let started = Instant::now() - Duration::from_secs(2);
        assert!(finish_capture(
            started,
            Duration::from_secs(1),
            (),
            || { panic!("expired candidate cannot be returned") },
            || Ok(())
        )
        .is_err());
    }

    #[test]
    fn managed_capture_rejects_database_edits_during_final_attestation() {
        let revision = std::cell::Cell::new(1);
        let result = finish_capture(
            Instant::now(),
            Duration::from_secs(60),
            "candidate",
            || {
                revision.set(2);
                Ok(())
            },
            || {
                if revision.get() != 1 {
                    return Err("managed database inputs changed during capture".into());
                }
                Ok(())
            },
        );
        assert!(result.is_err(), "a stale candidate must be discarded");
    }
}
