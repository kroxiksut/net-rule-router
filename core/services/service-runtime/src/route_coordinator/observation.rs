use super::*;
use crate::per_sid_orchestrator::RulesRead;
use crate::route_reconciler::{
    RoutePresenceObservation, RouteReconcileObservation, RouteSubmission,
};
use nrr_shared::diagnostics_dto::ApplicationRecoveryComponentOutcome;
use std::sync::atomic::{AtomicBool, Ordering};

/// One clean single-consumer pass. The first-contact planning cache can also
/// hold inputs from a failed or incomplete pass, so it is never a receipt.
pub(super) struct CompletedRoutePass {
    sid: String,
    inputs: Arc<super::liveness::PlanInputs>,
    adapters: Vec<AdapterInfo>,
    secondary: SecondaryRouteTarget,
    writes: u64,
    stale: AtomicBool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouteCoordinatorDisposition {
    #[default]
    Unreported,
    Recomputed,
    HeldUnreadable,
    NoSecondary,
    NoPolicy,
    NoServedUsers,
    PausedClear,
    PausedRetain,
    Merged,
    Teardown,
    RetainRuleRoutes,
    EmergencySweep,
    EmergencyOverlaySweep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteUserDisposition {
    Planned,
    NoSecondary,
    NoPolicy,
    SettingsOnly,
    ReadFallback,
    HeldUnreadable,
    PausedClear,
    PausedRetain,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RouteUserObservation {
    sid: String,
    pub disposition: RouteUserDisposition,
}

impl RouteUserObservation {
    pub fn sid(&self) -> &str {
        &self.sid
    }

    pub(super) fn new(sid: &str, disposition: RouteUserDisposition) -> Self {
        Self {
            sid: sid.to_owned(),
            disposition,
        }
    }
}

impl std::fmt::Debug for RouteUserObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteUserObservation")
            .field("disposition", &self.disposition)
            .finish()
    }
}

/// Coordinator decisions are distinct from a reconciler invocation. In
/// particular, a held plan has no table result, even with a zero legacy delta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteCoordinatorReport {
    pub delta: RouteReconcileDelta,
    pub disposition: RouteCoordinatorDisposition,
    pub table: Option<Box<RouteReconcileObservation>>,
    pub users: Vec<RouteUserObservation>,
    pub conflicts: usize,
    pub carried: usize,
    /// None when the coordinator did not read the planning table.
    pub planning_table_read: Option<bool>,
}

impl RouteCoordinatorReport {
    pub(super) fn without_table(
        disposition: RouteCoordinatorDisposition,
        delta: RouteReconcileDelta,
    ) -> Self {
        Self {
            delta,
            disposition,
            table: None,
            users: Vec::new(),
            conflicts: 0,
            carried: 0,
            planning_table_read: None,
        }
    }

    pub(super) fn from_table(
        disposition: RouteCoordinatorDisposition,
        result: crate::route_reconciler::ObservedRouteReconcile,
    ) -> Self {
        Self {
            delta: result.delta,
            disposition,
            table: Some(Box::new(result.observation)),
            users: Vec::new(),
            conflicts: 0,
            carried: 0,
            planning_table_read: None,
        }
    }

    pub fn log_summary(&self) {
        let held = self
            .users
            .iter()
            .filter(|user| user.disposition == RouteUserDisposition::HeldUnreadable)
            .count();
        let cached = self
            .users
            .iter()
            .filter(|user| user.disposition == RouteUserDisposition::ReadFallback)
            .count();
        tracing::debug!(target: "nrr::route-coordinator", disposition = ?self.disposition,
            users = self.users.len(), conflicts = self.conflicts, added = self.delta.added,
            removed = self.delta.removed, held, cached, carried = self.carried,
            available = ?self.planning_table_read, table = ?self.table, "route coordinator pass returned");
    }
}

impl SecondaryRouteCoordinator {
    /// Report the last clean route operation while its observed inputs match.
    /// This does not test packet delivery or re-apply policy.
    pub fn application_recovery_for_sid(&self, sid: &str) -> ApplicationRecoveryComponentOutcome {
        use crate::enforcement_write_gate::WriteAdmissionError;
        use ApplicationRecoveryComponentOutcome::{Applied, InProgress, Stale, Unknown};

        let _writer = match self.enforcement_writes.ordinary_within(Duration::ZERO) {
            Ok(writer) => writer,
            Err(WriteAdmissionError::Busy) => return InProgress,
            Err(WriteAdmissionError::RecoveryRequired) => return Unknown,
        };
        let _pass = match self.pass_lock.try_lock() {
            Ok(pass) => pass,
            Err(std::sync::TryLockError::WouldBlock) => return InProgress,
            Err(std::sync::TryLockError::Poisoned(_)) => return Unknown,
        };
        let last = self
            .last_route_application
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .filter(|last| last.sid == sid)
            .cloned();
        let Some(last) = last else {
            return Unknown;
        };
        if last.stale.load(Ordering::Relaxed)
            || last.inputs.generation != self.enforcement_writes.generation()
        {
            return Stale;
        }
        let policy_matches = || {
            let policy = self.route_source.load_for_sid(sid);
            self.route_source
                .read_failure_for(sid)
                .is_none()
                .then_some(policy == last.inputs.policy)
        };
        let rules_match = || match self.rules_provider.rules_read_with_source_for(sid) {
            RulesRead::Rules(rules) => Some(
                rules.source == last.inputs.book_source
                    && rules.snapshot.rule_book == last.inputs.rule_book,
            ),
            RulesRead::NoPolicy => Some(false),
            RulesRead::Unreadable(_) => None,
        };
        let adapters_match = || {
            self.api
                .get_adapter_infos()
                .ok()
                .map(|adapters| adapters == last.adapters)
        };
        // These providers are independent. Recheck in reverse order after
        // the other observations, so a policy changed while later inputs
        // were being read cannot inherit the previous pass's result.
        let inputs_match = || {
            Some(
                policy_matches()?
                    && rules_match()?
                    && adapters_match()?
                    && self
                        .paused_check
                        .as_ref()
                        .is_none_or(|check| check(sid) == PausedRouteDisposition::Active)
                    && !self.liveness.is_dead(
                        last.secondary.interface_index,
                        crate::boot_clock::BootInstant::now(),
                    )
                    && adapters_match()?
                    && rules_match()?
                    && policy_matches()?,
            )
        };
        let Some(inputs_match) = inputs_match() else {
            return Unknown;
        };
        let stale = !inputs_match || self.reconciler.write_count() != last.writes;
        if stale {
            last.stale.store(true, Ordering::Relaxed);
            Stale
        } else if self
            .last_route_application
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, &last))
        {
            Applied
        } else {
            Unknown
        }
    }

    pub(super) fn forget_route_application(&self) {
        *self
            .last_route_application
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }

    pub(super) fn record_route_application(
        &self,
        sid: &str,
        report: &RouteCoordinatorReport,
        adapters: Vec<AdapterInfo>,
        secondary: SecondaryRouteTarget,
    ) {
        let Some(table) = &report.table else {
            return;
        };
        let Some(planned_at) = table.planned_at else {
            return;
        };
        let writes = match table.submission {
            RouteSubmission::Submitted => planned_at.wrapping_add(1),
            RouteSubmission::NoActions => planned_at,
            RouteSubmission::Unreported => return,
        };
        if report.disposition != RouteCoordinatorDisposition::Recomputed
            || report.planning_table_read != Some(true)
            || report.conflicts != 0
            || report.carried != 0
            || !matches!(report.users.as_slice(), [user]
                if user.sid() == sid && user.disposition == RouteUserDisposition::Planned)
            || !matches!(
                table.presence,
                RoutePresenceObservation::NotNeeded
                    | RoutePresenceObservation::PortRead
                    | RoutePresenceObservation::SuppliedSnapshot
            )
            || table.newly_owned != report.delta.added
            || table.held_contested != 0
            || table.refused_teardown != 0
            || table.kept_ahead != 0
            || self.reconciler.write_count() != writes
        {
            return;
        }
        let Some(inputs) = self.pass_inputs.last(sid) else {
            return;
        };
        *self
            .last_route_application
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(CompletedRoutePass {
            sid: sid.to_owned(),
            inputs,
            adapters,
            secondary,
            writes,
            stale: AtomicBool::new(false),
        }));
    }

    pub fn recompute_for_observed(
        &self,
        sid: &str,
        resolution: &RouteResolution,
    ) -> Result<RouteCoordinatorReport, PlatformError> {
        let _writer = self.enforcement_writes.ordinary()?;
        let _pass = self.pass_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.forget_route_application();
        self.drop_machine_memo();
        let policy = self.route_source.load_for_sid(sid);
        let result = self.recompute_for_with_observed(sid, resolution, None, policy.as_ref());
        self.drop_machine_memo();
        result
    }
}
