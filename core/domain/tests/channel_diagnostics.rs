use std::time::Duration;

use nrr_domain::channel_diagnostics::{
    AdapterState, ChannelContext, DnsOutcome, DnsQuery, DnsStage, Exchange, ExchangeFact, Fact,
    FactSource, FactView, Handshake, ObservationTime, Reading, TransportEndpoint,
};
use nrr_domain::user_principal::UserPrincipal;
use nrr_domain::{RouteRole, TransportProtocol};

fn tick(seconds: u64) -> ObservationTime {
    ObservationTime::from_elapsed(Duration::from_secs(seconds))
}

fn channel() -> ChannelContext {
    ChannelContext {
        principal: UserPrincipal::from_linux_uid(1000),
        role: RouteRole::Secondary,
        adapter_id: Some("vpn0".into()),
        generation: 1,
    }
}

#[test]
fn adapter_up_and_dns_failure_leave_exchange_unknown() {
    let channel = channel();
    let now = tick(0);
    let ttl = Duration::from_secs(30);
    let adapter = Fact {
        channel: channel.clone(),
        subject: (),
        observed_at: now,
        valid_for: ttl,
        source: FactSource::AdapterMonitor,
        reading: Reading::Confirmed(AdapterState::Up),
    };
    let query = DnsQuery {
        stage: DnsStage::Local,
        hostname: "example.test".into(),
        record_type: 1,
        resolver: None,
        transport: TransportProtocol::Udp,
    };
    let dns = Fact {
        channel: channel.clone(),
        subject: query.clone(),
        observed_at: now,
        valid_for: ttl,
        source: FactSource::Resolver,
        reading: Reading::Confirmed(DnsOutcome::ResponseCode(2)),
    };
    let exchange: Option<&ExchangeFact> = None;
    let remote = TransportEndpoint {
        address: ([192, 0, 2, 1], 443).into(),
        transport: TransportProtocol::Tcp,
    };
    assert_eq!(
        Fact::view(Some(&adapter), &channel, &(), now),
        FactView::Current(&adapter)
    );
    assert_eq!(
        Fact::view(Some(&dns), &channel, &query, now),
        FactView::Current(&dns)
    );
    let upstream = DnsQuery {
        stage: DnsStage::Upstream,
        ..query.clone()
    };
    assert_eq!(
        Fact::view(Some(&dns), &channel, &upstream, now),
        FactView::Unknown
    );
    let aaaa_query = DnsQuery {
        record_type: 28,
        ..query
    };
    assert_eq!(
        Fact::view(Some(&dns), &channel, &aaaa_query, now),
        FactView::Unknown
    );
    assert_eq!(
        Fact::view(exchange, &channel, &remote, now),
        FactView::Unknown
    );
}

#[test]
fn dns_and_peer_observations_do_not_cross_transports_on_the_same_endpoint() {
    let channel = channel();
    let now = tick(0);
    let ttl = Duration::from_secs(30);
    let udp = TransportEndpoint {
        address: ([192, 0, 2, 53], 53).into(),
        transport: TransportProtocol::Udp,
    };
    let tcp = TransportEndpoint {
        transport: TransportProtocol::Tcp,
        ..udp
    };
    let dns = Fact {
        channel: channel.clone(),
        subject: DnsQuery {
            stage: DnsStage::Upstream,
            hostname: "example.test".into(),
            record_type: 1,
            resolver: Some(udp.address),
            transport: udp.transport,
        },
        observed_at: now,
        valid_for: ttl,
        source: FactSource::Resolver,
        reading: Reading::Confirmed(DnsOutcome::NoResponse),
    };
    let query_over_tcp = DnsQuery {
        transport: tcp.transport,
        ..dns.subject.clone()
    };
    let exchange = Fact {
        channel: channel.clone(),
        subject: udp,
        observed_at: now,
        valid_for: ttl,
        source: FactSource::PassiveTraffic,
        reading: Reading::Confirmed(Exchange::Bidirectional),
    };
    let handshake = Fact {
        channel: channel.clone(),
        subject: udp,
        observed_at: now,
        valid_for: ttl,
        source: FactSource::VpnProvider,
        reading: Reading::Confirmed(Handshake::SeenAt(now)),
    };
    assert_eq!(
        Fact::view(Some(&dns), &channel, &query_over_tcp, now),
        FactView::Unknown
    );
    assert_eq!(
        Fact::view(Some(&exchange), &channel, &tcp, now),
        FactView::Unknown
    );
    assert_eq!(
        Fact::view(Some(&handshake), &channel, &tcp, now),
        FactView::Unknown
    );
}

#[test]
fn an_absent_adapter_report_expires_and_cannot_cross_channel_contexts() {
    let channel = channel();
    let ttl = Duration::from_secs(10);
    let earlier = tick(0);
    let now = tick(10);
    let fact = Fact {
        channel: channel.clone(),
        subject: (),
        observed_at: now,
        valid_for: ttl,
        source: FactSource::AdapterMonitor,
        reading: Reading::Confirmed(AdapterState::Absent),
    };
    assert_eq!(
        Fact::view(Some(&fact), &channel, &(), tick(20)),
        FactView::Stale(&fact)
    );
    assert_eq!(
        Fact::view(Some(&fact), &channel, &(), earlier),
        FactView::Unknown
    );
    let contexts = [
        ChannelContext {
            principal: UserPrincipal::from_linux_uid(1001),
            ..channel.clone()
        },
        ChannelContext {
            role: RouteRole::Primary,
            ..channel.clone()
        },
        ChannelContext {
            adapter_id: Some("vpn1".into()),
            ..channel.clone()
        },
        ChannelContext {
            generation: 2,
            ..channel
        },
    ];
    for other in contexts {
        assert_eq!(Fact::view(Some(&fact), &other, &(), now), FactView::Unknown);
    }
}
