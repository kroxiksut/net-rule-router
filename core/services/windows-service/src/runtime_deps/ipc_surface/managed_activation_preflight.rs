use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use nrr_platform_api::active_principals::ActivePrincipalSource;
use nrr_platform_windows::win32_ffi::console_session::ManagedWtsPrincipals;
use nrr_service_runtime::per_sid_orchestrator::PerSidApplyOrchestrator;
use nrr_shared::ipc::IpcOperationName;
use nrr_shared::ipc_transport::IpcErrorCode;

const PREFLIGHT_COOLDOWN: Duration = Duration::from_secs(60);
static ADMISSION: ProbeAdmission = ProbeAdmission {
    last_start: Mutex::new(None),
    in_flight: AtomicBool::new(false),
};

#[derive(Default)]
struct ProbeAdmission {
    last_start: Mutex<Option<Instant>>,
    in_flight: AtomicBool,
}

impl ProbeAdmission {
    fn try_start(&self, now: Instant) -> Option<ProbeFlight<'_>> {
        let mut last_start = self.last_start.try_lock().ok()?;
        if last_start.is_some_and(|last| now.saturating_duration_since(last) < PREFLIGHT_COOLDOWN)
            || self
                .in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return None;
        }
        *last_start = Some(now);
        Some(ProbeFlight(&self.in_flight))
    }
}

struct ProbeFlight<'a>(&'a AtomicBool);

impl Drop for ProbeFlight<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) fn observer(
    orchestrator: Option<Weak<PerSidApplyOrchestrator>>,
) -> Arc<dyn Fn(Result<(), IpcErrorCode>) + Send + Sync> {
    Arc::new(move |result| {
        let Some(flight) = ADMISSION.try_start(Instant::now()) else {
            return;
        };
        let orchestrator = orchestrator.clone();
        // WTS and the log writer can wait on OS services. The IPC handler
        // never waits for this job, and an unfinished job holds the only slot.
        let _ = std::thread::Builder::new()
            .name("nrr-managed-preflight".into())
            .spawn(move || {
                let _flight = flight;
                observe_and_report(orchestrator, result);
            });
    })
}

fn observe_and_report(
    orchestrator: Option<Weak<PerSidApplyOrchestrator>>,
    result: Result<(), IpcErrorCode>,
) {
    let visible = ManagedWtsPrincipals::new().active_principals().ok();
    let tracking = orchestrator
        .and_then(|orchestrator| orchestrator.upgrade())
        .and_then(|orchestrator| orchestrator.managed_local_tracking().ok());
    let visible_without_local_acknowledgement =
        visible
            .as_ref()
            .zip(tracking.as_ref())
            .map(|(visible, tracking)| {
                visible
                    .iter()
                    .filter(|principal| {
                        tracking
                            .acknowledged
                            .binary_search_by(|sid| sid.as_str().cmp(principal.as_stored()))
                            .is_err()
                    })
                    .count()
            });

    let op = IpcOperationName::ManagedPolicyChange.slug();
    let wts_available = visible.is_some();
    let visible_users = visible.as_ref().map(Vec::len);
    let local_tracking_available = tracking.is_some();
    let local_acknowledged_users = tracking
        .as_ref()
        .map(|tracking| tracking.acknowledged.len());
    let local_uncertain_users = tracking.as_ref().map(|tracking| tracking.uncertain.len());
    match result {
        Ok(()) => tracing::info!(
            target: "nrr::activation",
            op,
            reason = "inactive_owner_saved",
            phase = "activation_preflight",
            scope = "partial",
            wts_available,
            visible_users,
            local_tracking_available,
            local_acknowledged_users,
            local_uncertain_users,
            visible_without_local_acknowledgement,
            "observed partial scope after saving an inactive managed policy owner"
        ),
        Err(error_code) => tracing::info!(
            target: "nrr::activation",
            msg_key = "ipc-request-failed",
            op,
            ?error_code,
            reason = "activation_refused",
            phase = "activation_preflight",
            scope = "partial",
            wts_available,
            visible_users,
            local_tracking_available,
            local_acknowledged_users,
            local_uncertain_users,
            visible_without_local_acknowledgement,
            "observed partial scope after managed policy activation was refused"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_activation_probe_does_not_queue_another_read_when_a_probe_stalls() {
        let admission = ProbeAdmission::default();
        let start = Instant::now();
        let flight = admission.try_start(start).expect("first attempt");
        let after_cooldown = start + PREFLIGHT_COOLDOWN;
        assert!(
            admission.try_start(after_cooldown).is_none(),
            "a stalled probe must still prevent a second job after the cooldown"
        );

        drop(flight);
        let next = admission
            .try_start(after_cooldown)
            .expect("a completed probe can be retried after the cooldown");
        drop(next);
        assert!(
            admission.try_start(after_cooldown).is_none(),
            "a fast probe must still apply the cooldown"
        );
    }
}
