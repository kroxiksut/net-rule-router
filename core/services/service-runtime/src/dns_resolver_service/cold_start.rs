//! Recovery when a DNS server starts after the adapter came up.

use std::sync::Weak;

use super::{Arc, ArmRefusal, DnsResolverController, DnsResolverFactory, Duration, Ordering};

pub(super) struct ColdStart {
    controller: Weak<DnsResolverController>,
    delay: Duration,
    // Keep this even when the worker exhausts its budget. Otherwise the
    // next ordinary route pass could restart a fast loop during an outage.
    ticket: Option<Arc<()>>,
}

impl DnsResolverController {
    /// Install at boot on a platform where the route pass can sleep through
    /// recovery of the upstream on an unchanged link.
    pub fn set_factory_with_upstream_retry(self: &Arc<Self>, factory: DnsResolverFactory) {
        self.install_recovering_factory(factory, Duration::from_secs(4));
    }

    fn install_recovering_factory(self: &Arc<Self>, factory: DnsResolverFactory, delay: Duration) {
        let mut inner = self.lock();
        inner.factory = Some(factory);
        inner.cold_start = Some(ColdStart {
            controller: Arc::downgrade(self),
            delay,
            ticket: None,
        });
    }
}

impl ColdStart {
    pub(super) fn reset(&mut self) {
        self.ticket = None;
    }

    pub(super) fn observe(&mut self, waiting: bool) {
        if !waiting {
            self.reset();
        } else if self.ticket.is_none() {
            let ticket = Arc::new(());
            let token = Arc::downgrade(&ticket);
            let controller = self.controller.clone();
            let delay = self.delay;
            match std::thread::Builder::new()
                .name("nrr-dns-upstream-retry".into())
                .spawn(move || retry(controller, token, delay))
            {
                Ok(_) => self.ticket = Some(ticket),
                Err(error) => tracing::warn!(target: "nrr::dns-resolver", %error,
                    "Could not schedule DNS recovery; ordinary watchdog remains active"),
            }
        }
    }
}

// Re-enter the watchdog under the controller lock. Only the current
// unanswered arm owns the ticket. Stop, sign-out and a successful probe
// revoke it even if another arm starts before the worker wakes.
fn retry(controller: Weak<DnsResolverController>, token: Weak<()>, delay: Duration) {
    for _ in 0..15 {
        std::thread::sleep(delay);
        let Some(controller) = controller.upgrade() else {
            return;
        };
        let mut inner = controller.lock();
        if !inner.desired
            || inner.disarmed
            || controller.shutting_down.load(Ordering::SeqCst)
            || token.upgrade().is_none()
        {
            return;
        }
        let action = controller.tick_locked(&mut inner);
        if !matches!(
            action,
            super::DnsWatchdogAction::Arming(super::DnsArmOutcome::Refused(ArmRefusal::NoUpstream))
        ) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn a_route_pass_cannot_restart_a_spent_cold_start_budget_until_a_new_arm() {
        let controller = Arc::new(DnsResolverController::new());
        let (attempt, observed) = mpsc::channel();
        controller.install_recovering_factory(
            Arc::new(move || {
                let _ = attempt.send(());
                Err(ArmRefusal::NoUpstream)
            }),
            Duration::from_millis(5),
        );
        controller.start();
        let expect_attempt = || {
            observed
                .recv_timeout(Duration::from_secs(2))
                .expect("retry")
        };
        for _ in 0..=15 {
            expect_attempt();
        }
        assert!(observed.recv_timeout(Duration::from_millis(100)).is_err());
        controller.tick();
        expect_attempt();
        assert!(
            observed.recv_timeout(Duration::from_millis(100)).is_err(),
            "watchdog reset the retry budget"
        );
        controller.stop();
        controller.start();
        expect_attempt();
        expect_attempt();
        controller.shutdown();
    }

    #[test]
    fn cold_start_rechecks_a_late_dns_server_without_an_adapter_event() {
        let controller = Arc::new(DnsResolverController::new());
        let (attempt, observed) = mpsc::channel();
        let count = std::sync::atomic::AtomicUsize::new(0);
        controller.install_recovering_factory(
            Arc::new(move || {
                let n = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let _ = attempt.send(n);
                if n < 2 {
                    Err(ArmRefusal::NoUpstream)
                } else {
                    // Sign-out while waiting must end the upstream retry chain.
                    Err(ArmRefusal::AwaitingSignIn)
                }
            }),
            Duration::from_millis(20),
        );
        controller.start();
        for expected in 0..3 {
            assert_eq!(observed.recv_timeout(Duration::from_secs(2)), Ok(expected));
        }
        assert!(observed.recv_timeout(Duration::from_millis(150)).is_err());
        controller.shutdown();
    }
}
