//! The evidence store is an in-memory diagnostic input, scoped to the
//! authenticated principal and independent from the candidate store.

#![allow(clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use nrr_domain::user_principal::UserPrincipal;
use nrr_service_runtime::boot_clock::BootInstant;
use nrr_service_runtime::initiator_evidence::{
    EvidenceStore, RecordError, EVIDENCE_TTL, MAX_OBSERVATIONS_PER_PRINCIPAL, MAX_PRINCIPALS,
};
use nrr_shared::initiator_evidence::{
    BrowserContext, BrowserFamily, BrowserPhase, BrowserResourceType, CandidateId, Completeness,
    DnsResult, Evidence, Hostname, Link, LinkAssessment, LinkBasis, LinkConfidence, LinkError,
    LinkTarget, Observation, ObservedTime, ProbeChannel, ProbeResult, ProcessInstance, Source,
    TimeDomain, SCHEMA_VERSION,
};
use nrr_shared::RouteRole;

fn dns() -> Observation {
    Observation {
        schema_version: SCHEMA_VERSION,
        source_version: Some(1),
        observed: Some(ObservedTime {
            domain: TimeDomain::SourceMonotonic,
            millis: 1,
            uncertainty_ms: None,
        }),
        completeness: Completeness::Unknown,
        evidence: Evidence::Dns {
            hostname: Hostname::new("shared.invalid"),
            result: DnsResult::Unknown,
            event: None,
        },
    }
}

#[test]
fn dns_diagnostics_refuse_unconsented_and_pre_enable_events() {
    use nrr_service_runtime::initiator_evidence::DnsEvidenceSession;

    let mut session = DnsEvidenceSession::default();
    let alice = UserPrincipal::from_linux_uid(1000);
    let bob = UserPrincipal::from_linux_uid(1001);
    let now = BootInstant::now();

    assert!(!session.read(&alice, now).enabled);
    assert!(!session.ingest(&alice, now, 101, dns()));
    assert!(session.set_enabled(&alice, true, 102));
    assert!(!session.ingest(&alice, now, 101, dns()));
    assert!(!session.ingest(&bob, now, 104, dns()));
    assert!(session.ingest(&alice, now, 104, dns()));
    assert_eq!(session.read(&alice, now).observed, 1);
    assert_eq!(session.read(&bob, now).observed, 0);
}

#[test]
fn dns_diagnostics_disable_erases_evidence_and_discards_queued_events() {
    use nrr_service_runtime::initiator_evidence::DnsEvidenceSession;

    let mut session = DnsEvidenceSession::default();
    let owner = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();

    assert!(session.set_enabled(&owner, true, 100));
    assert!(session.ingest(&owner, now, 102, dns()));
    assert_eq!(session.read(&owner, now).observed, 1);
    assert!(session.set_enabled(&owner, false, 103));
    assert!(session.set_enabled(&owner, true, 104));
    assert!(!session.ingest(&owner, now, 103, dns()));
    assert_eq!(session.read(&owner, now).observed, 0);
}

#[test]
fn dns_diagnostics_reject_a_reenable_sampled_before_revocation() {
    use nrr_service_runtime::initiator_evidence::DnsEvidenceSession;

    let mut session = DnsEvidenceSession::default();
    let owner = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    assert!(session.set_enabled(&owner, true, 100));
    assert!(session.set_enabled(&owner, false, 102));

    assert!(!session.set_enabled(&owner, true, 101));
    assert!(!session.ingest(&owner, now, 102, dns()));
    assert!(!session.read(&owner, now).enabled);
    assert!(session.set_enabled(&owner, true, 103));
    assert!(!session.ingest(&owner, now, 102, dns()));
}

#[test]
fn dns_diagnostics_reserve_no_consent_for_missing_or_baseline_identity() {
    use nrr_service_runtime::initiator_evidence::DnsEvidenceSession;

    let mut session = DnsEvidenceSession::default();
    for owner in [
        UserPrincipal::OsUser(String::new()),
        UserPrincipal::OsUser(nrr_domain::user_principal::BASELINE_PRINCIPAL.into()),
        UserPrincipal::baseline(),
    ] {
        assert!(!session.set_enabled(&owner, true, 100));
        assert!(!session.read(&owner, BootInstant::now()).enabled);
    }
}

#[test]
fn dns_diagnostics_require_an_unambiguous_tick_after_consent() {
    use nrr_service_runtime::initiator_evidence::DnsEvidenceSession;

    let mut session = DnsEvidenceSession::default();
    let owner = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    assert!(session.set_enabled(&owner, true, 100));
    assert!(!session.ingest(&owner, now, 99, dns()));
    assert!(!session.ingest(&owner, now, 100, dns()));
    assert!(!session.ingest(&owner, now, 101, dns()));
    assert!(session.ingest(&owner, now, 102, dns()));
    assert_eq!(session.read(&owner, now).observed, 1);
}

#[test]
fn another_principal_cannot_read_or_attach_the_observation() {
    let mut store = EvidenceStore::default();
    let a = UserPrincipal::from_linux_uid(1000);
    let b = UserPrincipal::from_linux_uid(1001);
    let now = BootInstant::now();
    let id = store.record(&a, now, dns()).expect("record DNS evidence");
    let candidate = CandidateId::new("arc-1").expect("candidate ID");
    let link = Link {
        observation: id,
        target: LinkTarget::Candidate(candidate),
        assessment: LinkAssessment::Unknown,
    };

    assert!(store.snapshot(&b, now).observations.is_empty());
    assert_eq!(
        store.record_link(&b, now, link.clone()),
        Err(LinkError::MissingObservation)
    );
    assert_eq!(store.record_link(&a, now, link), Ok(()));
    assert_eq!(store.snapshot(&a, now).observations.len(), 1);
}

#[test]
fn oversize_principal_volume_has_a_visible_loss_and_cannot_evict_other_users() {
    let mut store = EvidenceStore::default();
    let a = UserPrincipal::from_linux_uid(1000);
    let b = UserPrincipal::from_linux_uid(1001);
    let now = BootInstant::now();
    store.record(&a, now, dns()).expect("record evidence for a");
    for _ in 0..MAX_OBSERVATIONS_PER_PRINCIPAL {
        store
            .record(&b, now, dns())
            .expect("within per-user capacity");
    }
    assert_eq!(store.record(&b, now, dns()), Err(RecordError::Capacity));
    let snapshot = store.snapshot(&b, now);
    assert_eq!(snapshot.observations.len(), MAX_OBSERVATIONS_PER_PRINCIPAL);
    assert_eq!(snapshot.dropped(Source::Dns), 1);
    assert_eq!(store.snapshot(&a, now).observations.len(), 1);
    assert_eq!(store.snapshot(&a, now).dropped(Source::Dns), 0);
}

#[test]
fn a_principal_flood_cannot_create_an_unbounded_number_of_buckets() {
    let mut store = EvidenceStore::default();
    let now = BootInstant::now();
    for uid in (1000..).take(MAX_PRINCIPALS) {
        let user = UserPrincipal::from_linux_uid(uid);
        store
            .record(&user, now, dns())
            .expect("within principal capacity");
    }
    let overflow_user = UserPrincipal::from_linux_uid(2000);
    assert_eq!(
        store.record(&overflow_user, now, dns()),
        Err(RecordError::Capacity)
    );
    assert!(store.snapshot(&overflow_user, now).observations.is_empty());
    assert_eq!(store.snapshot(&overflow_user, now).dropped(Source::Dns), 0);
    assert!(store
        .record(&overflow_user, now + EVIDENCE_TTL, dns())
        .is_ok());
}

#[test]
fn observations_and_links_expire_even_with_future_source_time() {
    let mut store = EvidenceStore::default();
    let user = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    let mut future = dns();
    future.observed.as_mut().expect("event clock").millis = u64::MAX;
    let id = store.record(&user, now, future).expect("record evidence");
    let link = Link {
        observation: id,
        target: LinkTarget::Candidate(CandidateId::new("arc-1").expect("candidate ID")),
        assessment: LinkAssessment::Unknown,
    };

    assert_eq!(store.record_link(&user, now, link.clone()), Ok(()));
    let expired = store.snapshot(&user, now + EVIDENCE_TTL);
    assert!(expired.observations.is_empty());
    assert!(expired.links.is_empty());
    assert_eq!(
        store.record_link(&user, now + EVIDENCE_TTL, link),
        Err(LinkError::MissingObservation),
    );
}

#[test]
fn a_backwards_receipt_clock_clears_evidence_instead_of_extending_its_lifetime() {
    let mut store = EvidenceStore::default();
    let user = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    let later = now + Duration::from_secs(1);
    store
        .record(&user, later, dns())
        .expect("record before clock jump");
    assert!(store.snapshot(&user, now).observations.is_empty());
}

#[test]
fn unverified_hostname_matches_stay_ambiguous_and_a_gap_breaks_prior_links() {
    let mut store = EvidenceStore::default();
    let user = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    let mut evidence = dns();
    evidence.completeness = Completeness::Complete;
    let first = store
        .record(&user, now, evidence.clone())
        .expect("first query");
    let second = store
        .record(&user, now, evidence.clone())
        .expect("second query");
    assert_ne!(first, second);
    let assessment = LinkAssessment::correlation(LinkBasis::Hostname, 2);
    assert_eq!(assessment.confidence(), LinkConfidence::Ambiguous);
    let link = Link {
        observation: first,
        target: LinkTarget::Observation(second),
        assessment,
    };
    assert_eq!(store.record_link(&user, now, link.clone()), Ok(()));
    assert_eq!(store.snapshot(&user, now).links.len(), 1);

    evidence.completeness = Completeness::Gap;
    store
        .record(&user, now, evidence)
        .expect("retain gap marker");
    assert!(store.snapshot(&user, now).links.is_empty());
    assert_eq!(
        store.record_link(&user, now, link),
        Err(LinkError::IncompleteEvidence)
    );
}

#[test]
fn recycled_pid_cannot_support_a_process_instance_link() {
    let mut store = EvidenceStore::default();
    let user = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    let peer = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
    let record = |started| Observation {
        completeness: Completeness::Complete,
        evidence: Evidence::Connection {
            process: Some(ProcessInstance {
                pid: NonZeroU32::MIN,
                started: NonZeroU64::new(started).expect("process start identity"),
                session: None,
            }),
            peer: Some(peer),
        },
        ..dns()
    };
    let first = store.record(&user, now, record(1)).expect("old process");
    let newer = store.record(&user, now, record(2)).expect("recycled PID");
    let link = Link {
        observation: first,
        target: LinkTarget::Observation(newer),
        assessment: LinkAssessment::correlation(LinkBasis::ProcessInstance, 1),
    };
    assert_eq!(
        store.record_link(&user, now, link),
        Err(LinkError::IncompatibleEvidence)
    );
}

#[test]
fn a_redirect_does_not_join_missing_or_different_browser_profiles() {
    let mut store = EvidenceStore::default();
    let user = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    let browser = |profile| Observation {
        completeness: Completeness::Complete,
        evidence: Evidence::Browser {
            context: BrowserContext {
                family: BrowserFamily::Edge,
                instance: Some(NonZeroU64::MIN),
                profile,
                request: Some(NonZeroU64::MIN),
                document: None,
                tab: Some(0),
                frame: Some(0),
            },
            resource: Hostname::new("shared.invalid"),
            top_level: None,
            initiator: None,
            resource_type: Some(BrowserResourceType::SubFrame),
            phase: Some(BrowserPhase::Redirect {
                target: Hostname::new("next.invalid"),
            }),
        },
        ..dns()
    };
    let profile = Some(NonZeroU64::MIN);
    let first = store
        .record(&user, now, browser(profile))
        .expect("first event");
    let same = store
        .record(&user, now, browser(profile))
        .expect("same context");
    let different = store
        .record(&user, now, browser(NonZeroU64::new(2)))
        .expect("other profile");
    let unavailable = store
        .record(&user, now, browser(None))
        .expect("unknown profile");
    let link_to = |id| Link {
        observation: first,
        target: LinkTarget::Observation(id),
        assessment: LinkAssessment::correlation(LinkBasis::BrowserContext, 1),
    };
    assert_eq!(store.record_link(&user, now, link_to(same)), Ok(()));
    for id in [different, unavailable] {
        assert_eq!(
            store.record_link(&user, now, link_to(id)),
            Err(LinkError::IncompatibleEvidence)
        );
    }
    let snapshot = store.snapshot(&user, now);
    assert!(matches!(
        &snapshot.observations[0].observation.evidence,
        Evidence::Browser {
            context: BrowserContext { tab: Some(0), frame: Some(0), .. },
            resource_type: Some(BrowserResourceType::SubFrame),
            phase: Some(BrowserPhase::Redirect { target: Some(target) }),
            ..
        } if target.as_str() == "next.invalid"
    ));
}

#[test]
fn primary_and_secondary_probe_results_stay_separate_from_user_initiation() {
    let mut store = EvidenceStore::default();
    let user = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    let probe = |route, result| Observation {
        completeness: Completeness::Complete,
        evidence: Evidence::ServiceProbe {
            channel: ProbeChannel::Tls,
            route: Some(route),
            result,
        },
        ..dns()
    };
    let primary = store
        .record(&user, now, probe(RouteRole::Primary, ProbeResult::Answered))
        .expect("primary probe");
    let secondary = store
        .record(&user, now, probe(RouteRole::Secondary, ProbeResult::Failed))
        .expect("secondary probe");
    assert_ne!(primary, secondary);

    let link = Link {
        observation: primary,
        target: LinkTarget::Candidate(CandidateId::new("arc-1").expect("candidate ID")),
        assessment: LinkAssessment::correlation(LinkBasis::Hostname, 1),
    };
    assert_eq!(
        store.record_link(&user, now, link),
        Err(LinkError::IncompleteEvidence)
    );
    let snapshot = store.snapshot(&user, now);
    let mut results = snapshot
        .observations
        .iter()
        .map(|probe| &probe.observation.evidence);
    assert!(matches!(
        results.next(),
        Some(Evidence::ServiceProbe {
            route: Some(RouteRole::Primary),
            result: ProbeResult::Answered,
            ..
        })
    ));
    assert!(matches!(
        results.next(),
        Some(Evidence::ServiceProbe {
            route: Some(RouteRole::Secondary),
            result: ProbeResult::Failed,
            ..
        })
    ));
}

#[test]
fn unsupported_schema_and_url_like_hostname_cannot_be_retained() {
    assert!(Hostname::new("https://site.invalid/path?secret=1").is_none());
    assert!(Hostname::new("неизвестный.invalid").is_none());
    assert!(Hostname::new("site.invalid\n").is_none());
    assert!(Hostname::new(&"a".repeat(64)).is_none());
    assert!(CandidateId::new("arc-1/arc-2").is_none());
    assert_eq!(
        Hostname::new("OK.invalid.").as_ref().map(Hostname::as_str),
        Some("ok.invalid")
    );
    let mut store = EvidenceStore::default();
    let user = UserPrincipal::from_linux_uid(1000);
    let now = BootInstant::now();
    let mut unsupported = dns();
    unsupported.schema_version = SCHEMA_VERSION + 1;
    assert_eq!(
        store.record(&user, now, unsupported),
        Err(RecordError::UnsupportedSchema)
    );
    assert!(store.snapshot(&user, now).observations.is_empty());
}
