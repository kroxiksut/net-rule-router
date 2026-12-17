use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use nrr_domain::channel_diagnostics::{
    ChannelContext, FactSource, FactStore, FactView, ObservationTime, Reading, RouteFact,
};
use nrr_domain::{user_principal::UserPrincipal, RouteRole};

fn channel() -> ChannelContext {
    ChannelContext {
        principal: UserPrincipal::from_linux_uid(1000),
        role: RouteRole::Secondary,
        adapter_id: Some("vpn0".into()),
        generation: 1,
    }
}

fn ip(last: u8) -> IpAddr {
    [192, 0, 2, last].into()
}

fn tick(seconds: u64) -> ObservationTime {
    ObservationTime::from_elapsed(Duration::from_secs(seconds))
}

fn route(channel: &ChannelContext, last: u8, observed_at: ObservationTime) -> RouteFact {
    RouteFact {
        channel: channel.clone(),
        subject: ip(last),
        source: FactSource::RouteMonitor,
        observed_at,
        valid_for: Duration::from_secs(5),
        reading: Reading::Confirmed(true),
    }
}

#[test]
fn observation_expires_through_suspend_without_a_wake_signal() -> Result<(), &'static str> {
    let ctx = channel();
    // Synthetic ticks model a sleep-inclusive clock independently of the OS.
    let observed = tick(60);
    let active_tick = tick(61);
    let after_suspend = tick(61 + 8 * 60 * 60);
    let mut store = FactStore::new(&ctx, FactSource::RouteMonitor, NonZeroUsize::MIN, observed)
        .ok_or("valid context")?;
    let fact = RouteFact {
        channel: ctx.clone(),
        subject: ip(1),
        source: FactSource::RouteMonitor,
        observed_at: observed,
        valid_for: Duration::from_secs(5),
        reading: Reading::Confirmed(true),
    };
    assert!(store.record(fact, observed));
    assert!(matches!(
        store.view(&ctx, &ip(1), active_tick),
        FactView::Current(_)
    ));
    assert_eq!(store.view(&ctx, &ip(1), after_suspend), FactView::Unknown);
    Ok(())
}

#[test]
fn a_different_source_cannot_replace_or_age_out_a_matching_subject() -> Result<(), &'static str> {
    let ctx = channel();
    let now = tick(0);
    let mut store = FactStore::new(&ctx, FactSource::RouteMonitor, NonZeroUsize::MIN, now)
        .ok_or("valid context")?;
    assert!(store.record(route(&ctx, 1, now), now));
    let later = tick(5);
    let mut foreign = route(&ctx, 1, later);
    foreign.source = FactSource::Enforcement;
    foreign.reading = Reading::Confirmed(false);
    assert!(!store.record(foreign, later));
    assert!(matches!(
        store.view(&ctx, &ip(1), now),
        FactView::Current(fact) if fact.reading == Reading::Confirmed(true)
    ));
    Ok(())
}

#[test]
fn caller_cannot_retain_an_oversized_value_or_extend_the_store_ttl() -> Result<(), &'static str> {
    let ctx = channel();
    let now = tick(0);
    assert!(FactStore::<IpAddr, [u8; 4096]>::new(
        &ctx,
        FactSource::RouteMonitor,
        NonZeroUsize::MIN,
        now,
    )
    .is_none());
    let mut store = FactStore::new(&ctx, FactSource::RouteMonitor, NonZeroUsize::MIN, now)
        .ok_or("valid context")?;
    let mut fact = route(&ctx, 1, now);
    fact.valid_for = Duration::MAX;
    assert!(store.record(fact, now));
    let last = tick(599);
    assert!(matches!(
        store.view(&ctx, &ip(1), last),
        FactView::Current(_)
    ));
    assert_eq!(store.view(&ctx, &ip(1), tick(600)), FactView::Unknown);
    Ok(())
}

#[test]
fn another_principal_or_role_cannot_read_or_evict_facts() -> Result<(), &'static str> {
    let owner = channel();
    let now = tick(0);
    let mut store = FactStore::new(&owner, FactSource::RouteMonitor, NonZeroUsize::MIN, now)
        .ok_or("valid context")?;
    assert!(store.record(route(&owner, 1, now), now));
    for other in [
        ChannelContext {
            principal: UserPrincipal::from_linux_uid(1001),
            ..owner.clone()
        },
        ChannelContext {
            role: RouteRole::Primary,
            ..owner.clone()
        },
    ] {
        let later = tick(5);
        assert_eq!(store.view(&other, &ip(1), later), FactView::Unknown);
        assert!(!store.record(route(&other, 2, later), later));
    }
    assert!(matches!(
        store.view(&owner, &ip(1), now),
        FactView::Current(_)
    ));
    Ok(())
}

#[test]
fn adapter_reuse_and_restart_do_not_revive_previous_generation() -> Result<(), &'static str> {
    let first = channel();
    let now = tick(0);
    let mut store = FactStore::new(&first, FactSource::RouteMonitor, NonZeroUsize::MIN, now)
        .ok_or("valid context")?;
    assert!(store.record(route(&first, 1, now), now));
    let replacement = ChannelContext {
        adapter_id: Some("vpn1".into()),
        ..first.clone()
    };
    assert!(!store.advance(&replacement, now));
    assert_eq!(store.view(&replacement, &ip(1), now), FactView::Unknown);
    let replacement = ChannelContext {
        generation: 2,
        ..replacement
    };
    assert!(store.advance(&replacement, now));
    assert_eq!(store.view(&first, &ip(1), now), FactView::Unknown);
    assert!(!store.advance(&first, now));
    assert!(store.record(route(&replacement, 2, now), now));
    assert!(!store.record(route(&first, 1, now), now));
    assert!(matches!(
        store.view(&replacement, &ip(2), now),
        FactView::Current(_)
    ));
    let reused = ChannelContext {
        generation: 3,
        ..first.clone()
    };
    assert!(store.advance(&reused, now));
    assert!(!store.record(route(&first, 1, now), now));
    assert_eq!(store.view(&reused, &ip(1), now), FactView::Unknown);
    assert!(store.record(route(&reused, 1, now), now));
    let mut restarted: FactStore<IpAddr, bool> =
        FactStore::new(&reused, FactSource::RouteMonitor, NonZeroUsize::MIN, now)
            .ok_or("valid context")?;
    assert_eq!(restarted.view(&reused, &ip(1), now), FactView::Unknown);
    Ok(())
}

#[test]
fn refreshing_a_subject_preserves_its_slot_and_evicts_the_oldest_peer() -> Result<(), &'static str>
{
    let ctx = channel();
    let now = tick(0);
    let cap = NonZeroUsize::new(2).ok_or("nonzero cap")?;
    let mut store =
        FactStore::new(&ctx, FactSource::RouteMonitor, cap, now).ok_or("valid context")?;
    for i in [1, 2, 1, 3] {
        assert!(store.record(route(&ctx, i, now), now));
    }
    assert_eq!(store.view(&ctx, &ip(2), now), FactView::Unknown);
    for i in [1, 3] {
        assert!(matches!(
            store.view(&ctx, &ip(i), now),
            FactView::Current(_)
        ));
    }
    Ok(())
}

#[test]
fn requested_capacity_cannot_disable_the_store_limit() -> Result<(), &'static str> {
    let ctx = channel();
    let now = tick(0);
    let mut store = FactStore::new(&ctx, FactSource::RouteMonitor, NonZeroUsize::MAX, now)
        .ok_or("valid context")?;
    for i in 1..=65 {
        assert!(store.record(route(&ctx, i, now), now));
    }
    assert_eq!(store.view(&ctx, &ip(1), now), FactView::Unknown);
    assert!(matches!(
        store.view(&ctx, &ip(2), now),
        FactView::Current(_)
    ));
    assert!(matches!(
        store.view(&ctx, &ip(65), now),
        FactView::Current(_)
    ));
    Ok(())
}

#[test]
fn expired_future_and_pre_rollback_readings_cannot_become_current() -> Result<(), &'static str> {
    let ctx = channel();
    let start = tick(0);
    let later = tick(5);
    let mut store = FactStore::new(&ctx, FactSource::RouteMonitor, NonZeroUsize::MIN, start)
        .ok_or("valid context")?;
    assert!(store.record(route(&ctx, 1, start), start));
    assert!(!store.record(route(&ctx, 1, later), start));
    assert!(matches!(
        store.view(&ctx, &ip(1), start),
        FactView::Current(_)
    ));
    let mid = tick(1);
    let mut newest = route(&ctx, 1, mid);
    newest.valid_for = Duration::from_secs(4);
    newest.reading = Reading::Confirmed(false);
    assert!(store.record(newest, mid));
    assert!(!store.record(route(&ctx, 1, start), mid));
    assert!(matches!(
        store.view(&ctx, &ip(1), mid),
        FactView::Current(fact) if fact.reading == Reading::Confirmed(false)
    ));
    assert_eq!(store.view(&ctx, &ip(1), later), FactView::Unknown);
    assert!(store.record(route(&ctx, 2, later), later));
    assert_eq!(store.view(&ctx, &ip(2), start), FactView::Unknown);
    assert_eq!(store.view(&ctx, &ip(2), later), FactView::Unknown);
    assert!(!store.record(route(&ctx, 1, start), later));
    assert!(!store.record(route(&ctx, 2, later), later));
    let next = ChannelContext {
        generation: 2,
        ..ctx
    };
    assert!(store.advance(&next, later));
    assert!(store.record(route(&next, 2, later), later));
    Ok(())
}
