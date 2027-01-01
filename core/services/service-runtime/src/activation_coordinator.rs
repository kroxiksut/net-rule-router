//! `ActivationCoordinator` orchestrates the rules-revision lifecycle
//! (submit → dry-run → token → activate → rollback).
//!
//! The coordinator is **transport-agnostic** — IPC handlers wrap it.
//! It is **rules-content-agnostic** — `rules_json` is opaque, interpreted
//! only by the [`RulesApplyDispatcher`] (the production implementation
//! wraps `PerSidApplyOrchestrator`).
//!
//! ## Two-phase commit (rules-only, Variant C)
//!
//! ```text
//! Phase 1 — PRE-APPLY (one SQLite TX, fast)
//!   ├─ Verify token (consume via mutation_tokens)
//!   ├─ Snapshot active SIDs from ActiveSidRegistry
//!   ├─ Write ApplyAttemptMarker { phase: Applying, attempt_id }
//!   └─ Commit
//!
//! Phase 2a — PRE-FLIGHT (only for ApplyFailurePolicy::PreFlightThenAllOrNothing)
//!   ├─ For each SID, RulesApplyDispatcher::pre_flight_for_sid
//!   └─ If any fail → audit "pre-flight-failed" → Phase 3b PreFlightFailed
//!
//! Phase 2b — APPLY (slow, no SQLite lock)
//!   ├─ For each SID, RulesApplyDispatcher::apply_for_sid
//!   └─ Apply ApplyFailurePolicy:
//!       - AllOrNothing       — any failure ⇒ revert successful → Phase 3b
//!       - BestEffort         — keep partials → Phase 3a (with drift summary)
//!       - PreFlightThenAllOrNothing — at this stage same as AllOrNothing
//!
//! Phase 3a — COMMIT-ON-SUCCESS (SQLite TX)
//!   ├─ revisions: candidate→active, previous→superseded
//!   ├─ active_revision_pointer ← target
//!   ├─ ApplyAttemptMarker cleared
//!   ├─ Audit "revision-activated" or "pre-flight-passed-but-apply-failed"
//!   └─ Commit fails → revert touched SIDs, reject, clear marker,
//!      `ActivationNotRecorded` (the token stays spent)
//!
//! Phase 3b — COMMIT-ON-FAILURE (SQLite TX)
//!   ├─ revisions: candidate→rejected
//!   ├─ active_revision_pointer unchanged
//!   ├─ ApplyAttemptMarker cleared
//!   └─ Audit "revision-rejected" with per-SID details
//! ```
//!
//! ## Concurrency
//!
//! Concurrent activate requests serialise through:
//! 1. The IPC `MutationQueue` (single-writer FIFO).
//! 2. The partial unique index on `revisions` (only one row may carry
//!    `status='active'`) — `idx_one_active_revision_per_principal` scopes
//!    this per principal (one active row per OS-user), so the constraint
//!    serialises activations within a principal rather than globally.
//!
//! ## Crash recovery
//!
//! If the service crashes mid-Phase-2, the `ApplyAttemptMarker` survives
//! and `decide_recovery` consults it on next startup. Phase 3 commits are
//! atomic SQLite transactions — they either fully commit or leave no trace.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rusqlite::Connection;

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::revision::{RevisionId, RiskLevel};
use nrr_domain::rules_revision::{RevisionStatus, RulesRevisionSource};
use nrr_storage::revision_hmac::HmacVerification;
use nrr_storage::{
    ActiveRevisionPointer, ConsumeOutcome, MutationTokenStoreSqlite, RevisionRecord,
    RevisionsRepository,
};

use crate::active_sid_registry::ActiveSidRegistry;
use crate::crash_recovery::{ApplyAttemptMarker, ApplyMarkerStore, ApplyPhase};
use crate::state_lock::lock_state;

mod fixtures;
mod gate;
mod ports;
mod types;

pub use fixtures::*;
pub use ports::*;
pub use types::*;

// ── ActivationCoordinator ─────────────────────────────────────────────────────

/// Holds shared state required by the activation flow. The connection
/// is wrapped in an `Arc<Mutex<_>>` because the storage repositories
/// borrow it for the duration of a SQL transaction; serialising access
/// at the coordinator level matches the "single-writer" model.
pub struct ActivationCoordinator {
    conn: Arc<Mutex<Connection>>,
    sid_registry: Arc<ActiveSidRegistry>,
    dispatcher: Arc<dyn RulesApplyDispatcher>,
    marker_store: Arc<dyn ApplyMarkerStore>,
    audit: Arc<dyn ActivationAuditEmitter>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
    /// Wrapped in `Mutex` so the production `ApplyFailurePolicyWriter` can
    /// update via `Arc<ActivationCoordinator>` without needing `&mut`. Read
    /// once at the start of each `activate`, so the lock contention is
    /// negligible.
    failure_policy: Mutex<ApplyFailurePolicy>,
    /// Optional HMAC signing key for the `revisions.row_hmac` column.
    /// `None` in tests and during early bring-up (the platform key store
    /// wires it via [`Self::with_signing_key`] at bootstrap). When set, every
    /// revision repository this coordinator builds signs on insert and
    /// re-signs after each status-changing UPDATE, so external tampering
    /// is detectable.
    signing_key: Option<Vec<u8>>,
    /// Where `signing_key` came from; holds the re-sign marker that an
    /// acknowledged key reset clears.
    key_store: Option<Arc<dyn nrr_platform_api::key_store::KeyStore>>,
    /// The record of the active rules beside the key, `None` without a key.
    rules_anchor: Option<Arc<crate::rules_anchor::RulesAnchor>>,
    /// The no-tray routing-user fallback (console session under
    /// service-driven scope). Without it, an activation with a dead tray
    /// subscription dispatches to NOBODY: `active_sids()` is empty, the
    /// revision goes active in storage, and no WFP filter is ever compiled
    /// until the next tray connect.
    fallback_routing_sid: Option<crate::per_sid_orchestrator::FallbackRoutingSidFn>,
    /// Every served user, tray or no tray. A signed-in user without a tray is
    /// as routing-active as one with it, so an activation reaches them too.
    served_sids: Option<crate::per_sid_orchestrator::ServedSidsFn>,
    activation_gate: gate::ActivationGate,
    managed_policy_gate: gate::ActivationGate,
    enforcement_writes: Arc<crate::enforcement_write_gate::EnforcementWriteGate>,
    managed_dns: crate::managed_policy_transition::ManagedDnsAuthority,
    activation_wait: std::time::Duration,
}

/// A policy-setting change must recompile its consumers, even when the owner
/// does not have an active session of their own.
pub struct ManagedPolicyApplyTrigger {
    coordinator: Arc<ActivationCoordinator>,
    inner: Arc<dyn crate::ipc_handlers::providers::RoutePolicyApplyTrigger>,
}

impl ManagedPolicyApplyTrigger {
    pub fn new(
        coordinator: Arc<ActivationCoordinator>,
        inner: Arc<dyn crate::ipc_handlers::providers::RoutePolicyApplyTrigger>,
    ) -> Self {
        Self { coordinator, inner }
    }
}

impl crate::ipc_handlers::providers::RoutePolicyApplyTrigger for ManagedPolicyApplyTrigger {
    fn on_policy_changed(&self, principal: &str) {
        match self.coordinator.policy_change_targets(principal) {
            Ok(targets) => {
                for subject in targets {
                    self.inner.on_policy_changed(&subject);
                }
            }
            Err(error) => tracing::warn!(
                target: "nrr::activation",
                principal,
                error = %error,
                "the policy scope could not be read; retaining current enforcement",
            ),
        }
    }
}

// The coordinator guards its state behind a `Mutex`; `lock().expect(...)`
// propagates lock poisoning (a prior panic) as a panic — not a recoverable
// error path. These `expect()`s are deliberate.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl ActivationCoordinator {
    /// Bundles the shared dependencies. Production callers build this
    /// once at runtime startup and reuse it for every activation. Tests
    /// rebuild on every test for isolation.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conn: Arc<Mutex<Connection>>,
        sid_registry: Arc<ActiveSidRegistry>,
        dispatcher: Arc<dyn RulesApplyDispatcher>,
        marker_store: Arc<dyn ApplyMarkerStore>,
        audit: Arc<dyn ActivationAuditEmitter>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGenerator>,
        failure_policy: ApplyFailurePolicy,
    ) -> Self {
        Self {
            conn,
            sid_registry,
            dispatcher,
            marker_store,
            audit,
            clock,
            ids,
            failure_policy: Mutex::new(failure_policy),
            signing_key: None,
            key_store: None,
            rules_anchor: None,
            fallback_routing_sid: None,
            served_sids: None,
            activation_gate: gate::ActivationGate::default(),
            managed_policy_gate: gate::ActivationGate::default(),
            enforcement_writes: Arc::default(),
            managed_dns: crate::managed_policy_transition::ManagedDnsAuthority::default(),
            activation_wait: gate::ACTIVATION_GATE_WAIT,
        }
    }

    pub(crate) fn managed_dns_for(
        &self,
        connection: &Arc<Mutex<Connection>>,
    ) -> Option<crate::managed_policy_transition::ManagedDnsAuthority> {
        self.uses_managed_policy_state(connection)
            .then(|| self.managed_dns.clone())
    }

    #[must_use]
    pub fn with_enforcement_write_gate(
        mut self,
        gate: Arc<crate::enforcement_write_gate::EnforcementWriteGate>,
    ) -> Self {
        self.enforcement_writes = gate;
        self
    }

    pub(crate) fn uses_managed_policy_state(&self, connection: &Arc<Mutex<Connection>>) -> bool {
        Arc::ptr_eq(&self.conn, connection)
    }

    pub(crate) fn begin_managed_policy_write(
        &self,
    ) -> Result<gate::ActivationPass<'_>, PolicyError> {
        self.managed_policy_gate
            .enter(self.activation_wait)
            .ok_or(PolicyError::ActivationBusy)
    }

    /// An inactive selection confers no authority. Never switch modes or
    /// change a live owner through this path, even after a concurrent edit.
    pub(crate) fn select_inactive_managed_owner(
        &self,
        caller: &crate::ipc::IpcRequestContext,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        verify: impl FnOnce(&nrr_domain::user_principal::UserPrincipal) -> Result<(), String>,
    ) -> Result<
        crate::managed_policy_transition::TransitionOutcome,
        crate::managed_policy_transition::TransitionError,
    > {
        use crate::managed_policy_transition::{TransitionError, TransitionOutcome};
        if !caller.caller_is_elevated
            || !caller
                .caller_principal
                .as_ref()
                .is_some_and(|p| p.has_valid_os_user_key())
            || expected.enabled()
            || next.enabled()
        {
            return Err(TransitionError::Unauthorized);
        }
        // Account lookup may block. Do not retain database or writer locks.
        // A later activation must revalidate even a previously accepted owner.
        if let Some(owner) = next.selected_owner() {
            verify(owner).map_err(TransitionError::Precondition)?;
        }
        let Ok(_policy_write) = self.begin_managed_policy_write() else {
            return Ok(TransitionOutcome::Busy);
        };
        let Some(_activation) = self.activation_gate.enter(self.activation_wait) else {
            return Ok(TransitionOutcome::Busy);
        };
        let conn = lock_state(&self.conn);
        let current = crate::managed_policy_authority::load_for_write(&conn)
            .map_err(TransitionError::Journal)?;
        if &current != expected {
            return Ok(TransitionOutcome::StalePolicy);
        }
        if current.configuration() == next {
            return Ok(TransitionOutcome::Unchanged);
        }
        let updated = nrr_storage::managed_policy::ManagedPolicyRepository::new(&conn)
            .compare_and_set(expected, next, crate::timed_window::now_ms())
            .map_err(|error| TransitionError::Journal(error.to_string()))?;
        Ok(if updated {
            TransitionOutcome::Applied
        } else {
            TransitionOutcome::StalePolicy
        })
    }

    /// Run a managed-policy transition under the same gates as rule writers.
    /// The caller context must come from the authenticated IPC transport. The
    /// platform port must apply directly without re-entering these gates.
    pub fn change_managed_policy<P: crate::managed_policy_transition::ManagedTransitionPort>(
        &self,
        caller: &crate::ipc::IpcRequestContext,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        pause: &crate::routing_pause::RoutingPauseCoordinator,
        port: &mut P,
        now_ms: i64,
    ) -> Result<
        crate::managed_policy_transition::TransitionOutcome,
        crate::managed_policy_transition::TransitionError,
    > {
        use crate::managed_policy_transition::{TransitionError, TransitionOutcome};
        let administrator = caller
            .caller_principal
            .as_ref()
            .filter(|principal| caller.caller_is_elevated && principal.has_valid_os_user_key())
            .ok_or(TransitionError::Unauthorized)?;
        let Ok(_policy_write) = self.begin_managed_policy_write() else {
            return Ok(TransitionOutcome::Busy);
        };
        let Some(_activation) = self.activation_gate.enter(self.activation_wait) else {
            return Ok(TransitionOutcome::Busy);
        };
        self.with_managed_enforcement(Some((expected, next)), pause, |dns| {
            crate::managed_policy_transition::ManagedTransitionCoordinator::new(&self.conn, port)
                .with_dns(dns)
                .change(administrator, expected, next, now_ms)
        })
    }

    /// Startup recovery uses the same writer gates. A pending journal alone
    /// never authorizes release of the platform guard.
    pub fn recover_managed_policy<P: crate::managed_policy_transition::ManagedTransitionPort>(
        &self,
        pause: &crate::routing_pause::RoutingPauseCoordinator,
        port: &mut P,
        now_ms: i64,
    ) -> Result<
        crate::managed_policy_transition::TransitionOutcome,
        crate::managed_policy_transition::TransitionError,
    > {
        use crate::managed_policy_transition::TransitionOutcome;
        let Ok(_policy_write) = self.begin_managed_policy_write() else {
            return Ok(TransitionOutcome::Busy);
        };
        let Some(_activation) = self.activation_gate.enter(self.activation_wait) else {
            return Ok(TransitionOutcome::Busy);
        };
        self.with_managed_enforcement(None, pause, |dns| {
            crate::managed_policy_transition::ManagedTransitionCoordinator::new(&self.conn, port)
                .with_dns(dns)
                .recover(now_ms)
        })
    }

    fn with_managed_enforcement(
        &self,
        requested_change: Option<(&ManagedPolicySnapshot, &ManagedPolicyConfiguration)>,
        pause: &crate::routing_pause::RoutingPauseCoordinator,
        execute: impl FnOnce(
            crate::managed_policy_transition::ManagedDnsAuthority,
        ) -> Result<
            crate::managed_policy_transition::TransitionOutcome,
            crate::managed_policy_transition::TransitionError,
        >,
    ) -> Result<
        crate::managed_policy_transition::TransitionOutcome,
        crate::managed_policy_transition::TransitionError,
    > {
        use crate::enforcement_write_gate::WriteAdmissionError;
        use crate::managed_policy_transition::{TransitionError, TransitionOutcome};

        let writer = match self.enforcement_writes.try_managed() {
            Ok(writer) => writer,
            Err(WriteAdmissionError::Busy) => return Ok(TransitionOutcome::Busy),
            Err(error) => return Err(TransitionError::Precondition(error.to_string())),
        };
        let was_held = writer.was_held();
        let readiness = pause.guard_managed_mode_readiness();
        if let (Ok(_), Some((expected, next))) = (&readiness, requested_change.filter(|_| was_held))
        {
            self.managed_dns.hold();
            let (current, pending) =
                crate::managed_policy_authority::load_for_status(&lock_state(&self.conn))
                    .map_err(TransitionError::Journal)?;
            return if pending.is_none() && &current == expected && current.configuration() == next {
                Ok(TransitionOutcome::Unchanged)
            } else {
                Err(TransitionError::Precondition(
                    WriteAdmissionError::RecoveryRequired.to_string(),
                ))
            };
        }
        let staged_dns = self.managed_dns.defer_publication();
        let outcome = match &readiness {
            Ok(_) => execute(staged_dns.clone()),
            Err(error) => Err(TransitionError::Precondition(error.to_string())),
        };
        let changed = matches!(
            &outcome,
            Ok(TransitionOutcome::Applied | TransitionOutcome::Recovered)
        ) || (was_held && matches!(&outcome, Ok(TransitionOutcome::Stable)));
        let confirmed = changed || matches!(&outcome, Ok(TransitionOutcome::Stable));
        let conn = lock_state(&self.conn);
        let final_check = crate::managed_policy_authority::load_for_status(&conn)
            .map_err(TransitionError::Journal)
            .and_then(|(current, pending)| {
                if pending.is_some() {
                    return Err(TransitionError::JournalChanged);
                }
                if confirmed {
                    if !staged_dns.publish_verified(&current) {
                        return Err(TransitionError::JournalChanged);
                    }
                } else if was_held || (requested_change.is_none() && current.enabled()) {
                    // A stable journal cannot replace failed restart attestation.
                    return Err(TransitionError::Precondition(
                        WriteAdmissionError::RecoveryRequired.to_string(),
                    ));
                }
                Ok(())
            });
        if final_check.is_err() {
            self.managed_dns.hold();
        }
        writer.complete(final_check.is_ok(), changed);
        if confirmed || matches!(&outcome, Ok(TransitionOutcome::Unchanged)) {
            final_check?;
        }
        outcome
    }

    pub(crate) fn managed_policy_configuration(
        &self,
    ) -> Result<ManagedPolicySnapshot, PolicyError> {
        let conn = lock_state(&self.conn);
        crate::managed_policy_authority::load(&conn).map_err(|message| {
            PolicyError::StorageFailure {
                operation: "managed_policy.get",
                message,
            }
        })
    }

    pub(crate) fn managed_policy_mutation_configuration(
        &self,
    ) -> Result<ManagedPolicySnapshot, PolicyError> {
        let conn = lock_state(&self.conn);
        crate::managed_policy_authority::load_for_write(&conn).map_err(|message| {
            PolicyError::StorageFailure {
                operation: "managed_policy.get_for_write",
                message,
            }
        })
    }

    /// Fixture transition used to exercise managed policy consumers. Production
    /// activation must use the durable transition journal and verified OS guard.
    #[cfg(test)]
    fn compare_managed_policy_configuration(
        &self,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        now_ms: i64,
        pause_coordinator: Option<&crate::routing_pause::RoutingPauseCoordinator>,
    ) -> Result<bool, PolicyError> {
        let _policy_write = self.begin_managed_policy_write()?;
        let _activation = self
            .activation_gate
            .enter(self.activation_wait)
            .ok_or(PolicyError::ActivationBusy)?;
        let _pause_readiness = if next.enabled() {
            let pause_coordinator = pause_coordinator.ok_or_else(|| PolicyError::StorageFailure {
                operation: "managed_policy.pause_readiness",
                message: "the effective routing pause state must be verified before enabling managed policy".into(),
            })?;
            Some(
                pause_coordinator
                    .guard_managed_mode_readiness()
                    .map_err(|error| PolicyError::StorageFailure {
                        operation: "managed_policy.pause_readiness",
                        message: error.to_string(),
                    })?,
            )
        } else {
            None
        };
        let conn = lock_state(&self.conn);
        if next.enabled()
            && !nrr_storage::pause_state::RoutingPauseStateRepository::new(&conn)
                .list_paused()
                .map_err(|error| PolicyError::StorageFailure {
                    operation: "managed_policy.pause_readiness",
                    message: error.to_string(),
                })?
                .is_empty()
        {
            return Err(PolicyError::StorageFailure {
                operation: "managed_policy.pause_readiness",
                message: "resume every paused user's routing before enabling managed policy".into(),
            });
        }
        let changed = nrr_storage::managed_policy::ManagedPolicyRepository::new(&conn)
            .compare_and_set(expected, next, now_ms)
            .map_err(|error| PolicyError::StorageFailure {
                operation: "managed_policy.compare_and_set",
                message: error.to_string(),
            })?;
        if changed {
            crate::production_rules_provider::note_managed_policy_changed();
        }
        Ok(changed)
    }

    /// Attach the no-tray routing-user fallback
    /// (see the `fallback_routing_sid` field doc). A builder so the many
    /// existing `new(...)` call sites stay untouched.
    #[must_use]
    pub fn with_fallback_routing_sid(
        mut self,
        fallback: crate::per_sid_orchestrator::FallbackRoutingSidFn,
    ) -> Self {
        self.fallback_routing_sid = Some(fallback);
        self
    }

    /// Attach the served set (see the `served_sids` field doc).
    #[must_use]
    pub fn with_served_sids(mut self, served: crate::per_sid_orchestrator::ServedSidsFn) -> Self {
        self.served_sids = Some(served);
        self
    }

    /// The SIDs an activation applies to — every routing-active (tray-connected)
    /// SID plus every served user without a tray (or, unwired, the fallback
    /// routing user with no tray at all) — SCOPED to the principal whose
    /// revision is being applied.
    ///
    /// A revision belongs to one principal. Applying it to everyone active is
    /// how a second user's machine ends up enforcing the first user's rules,
    /// and how an `AllOrNothing` failure rolls that second user back to a
    /// revision that was never theirs. The admin baseline is the one principal
    /// that legitimately spans users, and only those who have not diverged: a
    /// user running their own revision is not running the baseline.
    ///
    /// Shared by dry-run, Phase 1 and the pre-flight re-check so all three see
    /// the SAME set.
    fn apply_target_sids(
        &self,
        configuration: &ManagedPolicyConfiguration,
        principal: &str,
    ) -> Vec<String> {
        let mut active = self.sid_registry.active_sids();
        if let Some(served) = self.served_sids.as_ref() {
            for sid in served() {
                if !active.contains(&sid) {
                    active.push(sid);
                }
            }
        } else if active.is_empty() {
            active.extend(self.fallback_routing_sid.as_ref().and_then(|f| f()));
        }
        if !configuration.enabled() && principal != nrr_storage::BASELINE_PRINCIPAL {
            return active.into_iter().filter(|s| s == principal).collect();
        }
        self.still_inheriting(configuration, principal, &active)
    }

    /// Settings changes of the managed owner affect every served subject.
    pub fn policy_change_targets(&self, principal: &str) -> Result<Vec<String>, PolicyError> {
        let configuration = self.managed_policy_configuration()?;
        if configuration.effective_owner().is_some_and(|owner| {
            owner.as_stored() == principal || principal == nrr_storage::BASELINE_PRINCIPAL
        }) {
            Ok(self.apply_target_sids(configuration.configuration(), principal))
        } else {
            Ok(vec![principal.to_string()])
        }
    }

    /// Enable HMAC signing of `revisions`
    /// rows. The bootstrap calls this once with the DPAPI-sourced key
    /// before the coordinator handles any mutation. A builder rather
    /// than a `new` parameter so the dozens of existing `new(...)`
    /// call sites (tests, recovery paths) stay untouched and simply
    /// run unsigned.
    #[must_use]
    pub fn with_signing_key(mut self, key: Vec<u8>) -> Self {
        self.signing_key = Some(key);
        self
    }

    /// The key an administrator's audit chain restart is sealed with. `None`
    /// without a signing key: then no restart can be told from a forged one.
    pub fn audit_restart_key(&self) -> Option<nrr_diagnostics::AuditRestartKey> {
        self.signing_key
            .as_deref()
            .and_then(nrr_diagnostics::AuditRestartKey::derive)
    }

    /// The store the signing key was loaded from, so acknowledging a key
    /// reset can clear its re-sign marker.
    #[must_use]
    pub fn with_key_store(
        mut self,
        key_store: Arc<dyn nrr_platform_api::key_store::KeyStore>,
    ) -> Self {
        self.key_store = Some(key_store);
        self
    }

    /// The record of the active rules kept beside the key; every commit of
    /// rules below goes through [`Self::anchored`].
    #[must_use]
    pub fn with_rules_anchor(mut self, anchor: Arc<crate::rules_anchor::RulesAnchor>) -> Self {
        self.rules_anchor = Some(anchor);
        self
    }

    /// Runs a commit of rules with the record kept in step with it.
    pub(crate) fn anchored<T>(
        &self,
        scope: &crate::rules_anchor::AnchorScope,
        commit: impl FnOnce() -> T,
    ) -> T {
        match &self.rules_anchor {
            Some(anchor) => anchor.change(&self.conn, scope, commit),
            None => commit(),
        }
    }

    /// Records the active rules as the database holds them now: what an
    /// administrator's acknowledgement accepts. A no-op without a record.
    pub(crate) fn re_record_rules_anchor(&self) -> Result<(), PolicyError> {
        match &self.rules_anchor {
            Some(anchor) => {
                anchor
                    .re_record(&self.conn)
                    .map_err(|message| PolicyError::StorageFailure {
                        operation: "re_record_rules_anchor",
                        message,
                    })
            }
            None => Ok(()),
        }
    }

    pub(crate) fn ctl_active_rules(&self) -> Option<nrr_shared::ipc_payloads::CtlActiveRules> {
        let conn = lock_state(&self.conn);
        crate::rules_anchor::read_ctl_active_rules(&conn)
    }

    pub(crate) fn remember_rollback_ack(
        &self,
        alert: &nrr_diagnostics::audit::alert::SecurityAlert,
        expected: &nrr_shared::ipc_payloads::CtlActiveRules,
        receipt: &nrr_diagnostics::audit::writer::AuditEventLocation,
    ) -> Result<(), String> {
        self.rules_anchor
            .as_ref()
            .ok_or("rules anchor unavailable")?
            .remember_rollback_ack(&self.conn, alert, expected, receipt)
    }

    pub(crate) fn with_verified_rollback<T>(
        &self,
        alert: &nrr_diagnostics::audit::alert::SecurityAlert,
        run: impl FnOnce(&Connection) -> Result<T, String>,
    ) -> Result<T, String> {
        self.rules_anchor
            .as_ref()
            .ok_or("rules anchor unavailable")?
            .with_verified_rollback(&self.conn, alert, run)
    }

    pub(crate) fn re_record_reviewed_rules_anchor<T>(
        &self,
        expected: &nrr_shared::ipc_payloads::CtlActiveRules,
        commit: impl FnOnce() -> T,
    ) -> Result<T, PolicyError> {
        let anchor = self
            .rules_anchor
            .as_ref()
            .ok_or_else(|| PolicyError::StorageFailure {
                operation: "re_record_reviewed_rules_anchor",
                message: "rules anchor unavailable".into(),
            })?;
        anchor
            .re_record_ctl_checked(&self.conn, expected, commit)
            .map_err(|message| PolicyError::StorageFailure {
                operation: "re_record_reviewed_rules_anchor",
                message,
            })
    }

    /// Principals whose active rules moved past this coordinator.
    pub(crate) fn rules_anchor_disagreements(&self) -> Vec<crate::rules_anchor::Disagreement> {
        self.rules_anchor
            .as_ref()
            .map(|anchor| anchor.disagreements_now(&self.conn))
            .unwrap_or_default()
    }

    /// Build a `RevisionsRepository` over `conn`, carrying the signing
    /// key when one is configured. Centralises the
    /// signed-vs-unsigned choice so no call site can forget it.
    fn revisions_repo<'c>(&self, conn: &'c Connection) -> RevisionsRepository<'c> {
        match &self.signing_key {
            Some(key) => RevisionsRepository::with_signing_key(conn, key.clone()),
            None => RevisionsRepository::new(conn),
        }
    }

    /// Every signed row with its verdict under the current key. Empty without
    /// a key: nothing can be verified, so nothing can be adopted either.
    pub(crate) fn integrity_scan(
        &self,
    ) -> Result<Vec<nrr_storage::revisions::ScannedRow>, PolicyError> {
        if self.signing_key.is_none() {
            return Ok(Vec::new());
        }
        let conn = lock_state(&self.conn);
        self.revisions_repo(&conn)
            .integrity_scan()
            .map_err(|e| PolicyError::StorageFailure {
                operation: "integrity_scan",
                message: e.to_string(),
            })
    }

    /// Re-signs the requested rows that still hold the content they were
    /// shown with. See [`RevisionsRepository::adopt_rows`].
    pub(crate) fn adopt_rows(
        &self,
        requests: &[nrr_storage::revisions::AdoptionRequest<'_>],
    ) -> Result<Vec<nrr_storage::revisions::AdoptionOutcome>, PolicyError> {
        // An adopted row's content becomes the trusted one, its record too.
        let principals: std::collections::BTreeSet<String> =
            requests.iter().map(|r| r.principal.to_owned()).collect();
        let scope = crate::rules_anchor::AnchorScope::Of(principals.into_iter().collect());
        self.anchored(&scope, || {
            let conn = lock_state(&self.conn);
            self.revisions_repo(&conn)
                .adopt_rows(requests)
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "adopt_rows",
                    message: e.to_string(),
                })
        })
    }

    /// Whether the key store holds the re-sign marker written for the current
    /// key — the only thing that lets a key-reset acknowledgement adopt rows.
    pub(crate) fn key_reset_pending(&self) -> bool {
        match (&self.signing_key, &self.key_store) {
            (Some(key), Some(store)) => {
                crate::tamper_bootstrap::resign_pending(store.as_ref(), key)
            }
            _ => false,
        }
    }

    /// Lets the next boot sweep run again. Only after the acknowledged rows
    /// were re-signed with a key: unsigned, nothing was re-signed and the rows
    /// still predate the key.
    pub(crate) fn clear_key_reset_marker(&self) -> Result<(), PolicyError> {
        let (Some(_), Some(store)) = (&self.signing_key, &self.key_store) else {
            return Ok(());
        };
        store
            .delete_resign_marker()
            .map_err(|e| PolicyError::StorageFailure {
                operation: "delete_resign_marker",
                message: e.to_string(),
            })
    }

    /// Replaces the failure policy. Takes `&self` so the production
    /// `ApplyFailurePolicyWriter` can call it through
    /// `Arc<ActivationCoordinator>` after persisting the new slug.
    pub fn set_failure_policy(&self, policy: ApplyFailurePolicy) {
        *self
            .failure_policy
            .lock()
            .expect("failure_policy mutex poisoned") = policy;
    }

    pub fn failure_policy(&self) -> ApplyFailurePolicy {
        *self
            .failure_policy
            .lock()
            .expect("failure_policy mutex poisoned")
    }

    // ── submit_candidate ─────────────────────────────────────────────────────

    /// Persists a new candidate revision, deduping by content hash. If
    /// an existing revision (any status) carries the same content hash,
    /// returns its id without inserting a duplicate.
    ///
    /// `pub(crate)` so the type system enforces the
    /// single mutation channel invariant: only the in-crate
    /// `ProductionMutationExecutor` (reached via the IPC
    /// `MutationSubmitHandler`) can create candidate revisions.
    /// External crates / integration tests must use the trait
    /// (`MutationExecutor::preview` / `::execute`).
    pub(crate) fn submit_candidate(
        &self,
        submission: CandidateSubmission,
    ) -> Result<RevisionId, PolicyError> {
        // Before the dedup: resubmitting an old revision's content is a new
        // submission, while rollback — which re-activates history on purpose —
        // never comes through here.
        let carried = self.rules_json_in_force_for(&submission.principal);
        if let Some((rule_id, reason)) =
            unsupported_rule_shape(&submission.rules_json, carried.as_deref())
        {
            return Err(PolicyError::UnsupportedRuleShape { rule_id, reason });
        }
        if let Some(hit) = control_character_in_rules(&submission.rules_json) {
            return Err(PolicyError::ControlCharacterInRule {
                rule_id: hit.rule_id,
                field: hit.field,
            });
        }
        let rules = rules_with_refused_values(&submission.rules_json, carried.as_deref());
        if !rules.is_empty() {
            return Err(PolicyError::InvalidRuleValue { rules });
        }
        if let Some(network) = network_on_both_routes(&submission.rules_json, carried.as_deref()) {
            return Err(PolicyError::NetworkOnBothRoutes { network });
        }
        if let Some(folder) = folder_on_both_routes(&submission.rules_json, carried.as_deref()) {
            return Err(PolicyError::FolderOnBothRoutes { folder });
        }
        let conn = lock_state(&self.conn);
        let repo = self.revisions_repo(&conn);
        let principal = submission.principal.as_str();

        if let Some(existing) = repo
            .find_by_content_hash_for(principal, &submission.content_hash)
            .map_err(|e| PolicyError::StorageFailure {
                operation: "find_by_content_hash",
                message: e.to_string(),
            })?
        {
            let id = parse_revision_id(&existing.revision_id)?;
            // Audit never runs under the state lock: a panic there poisons it.
            drop(conn);
            self.audit.emit(ActivationAuditEvent::RevisionSubmitted {
                principal: principal.to_string(),
                revision_id: existing.revision_id.clone(),
                content_hash: existing.content_hash.clone(),
                source: submission.source,
                correlation_id: submission.correlation_id.clone(),
                was_dedup: true,
            });
            return Ok(id);
        }

        let revision_id = self.ids.new_revision_id();
        let now = self.clock.now_secs();
        let record = RevisionRecord {
            revision_id: revision_id.as_str().to_string(),
            content_hash: submission.content_hash.clone(),
            rules_json: submission.rules_json,
            status: RevisionStatus::Candidate,
            source: submission.source,
            correlation_id: submission.correlation_id.clone(),
            created_at: now,
            activated_at: None,
            superseded_at: None,
            superseded_by: None,
            rejected_reason: None,
            review_summary_json: submission.review_summary_json,
            risk_level: submission.risk_level,
        };
        repo.insert_candidate_for(principal, &record)
            .map_err(|e| PolicyError::StorageFailure {
                operation: "insert_candidate",
                message: e.to_string(),
            })?;
        drop(conn);

        self.audit.emit(ActivationAuditEvent::RevisionSubmitted {
            principal: principal.to_string(),
            revision_id: revision_id.as_str().to_string(),
            content_hash: submission.content_hash,
            source: submission.source,
            correlation_id: submission.correlation_id,
            was_dedup: false,
        });
        Ok(revision_id)
    }

    // ── dry run ──────────────────────────────────────────────────────────────

    /// The same plan for rules that have NOT been stored as a candidate.
    ///
    /// The GUI's preview is a read: it asks "what would this do". Routing it
    /// through `submit_candidate` meant every press of it wrote a revision row
    /// — an operation classed as a read mutating the table it reads, and a
    /// pending list that filled with previews the user never asked to keep.
    pub(crate) fn dry_run_rules(
        &self,
        principal: &str,
        rules_json: &str,
        correlation_id: &str,
    ) -> DryRunSummary {
        let summary = self.plan_rules(principal, rules_json);
        self.audit.emit(ActivationAuditEvent::DryRunRequested {
            principal: principal.to_string(),
            revision_id: String::new(),
            correlation_id: correlation_id.to_string(),
        });
        summary
    }

    /// Shared body: per-SID action plans plus pre-flight warnings for
    /// `rules_json`, with no revision of its own.
    fn plan_rules(&self, principal: &str, rules_json: &str) -> DryRunSummary {
        let configuration = match self.managed_policy_configuration() {
            Ok(configuration) => configuration,
            Err(error) => {
                return DryRunSummary {
                    revision_id: None,
                    action_plans: Vec::new(),
                    pre_flight_warnings: vec![PreFlightWarning {
                        sid: principal.to_string(),
                        category: PreFlightCategory::InvalidRulesContent,
                        subjects: Vec::new(),
                        message: error.to_string(),
                    }],
                    estimated_duration_ms: 0,
                }
            }
        };
        let sids = self.apply_target_sids(configuration.configuration(), principal);
        let mut action_plans: Vec<SidActionPlanSummary> = Vec::with_capacity(sids.len());
        let mut warnings: Vec<PreFlightWarning> = Vec::new();
        for sid in &sids {
            let (plan, sid_warnings) = self
                .dispatcher
                .plan_with_pre_flight_for_sid(sid, rules_json);
            match plan {
                Ok(plan) => action_plans.push(plan),
                Err(failure) => warnings.push(PreFlightWarning {
                    sid: failure.sid,
                    category: PreFlightCategory::InvalidRulesContent,
                    subjects: Vec::new(),
                    message: failure.message,
                }),
            }
            warnings.extend(sid_warnings);
        }
        DryRunSummary {
            revision_id: None,
            action_plans,
            pre_flight_warnings: warnings,
            estimated_duration_ms: 0, // TODO: no apply-timing instrumentation exists yet
        }
    }

    // ── issue_confirmation_token ─────────────────────────────────────────────

    pub fn issue_confirmation_token(
        &self,
        revision_id: &RevisionId,
        ttl_secs: i64,
    ) -> Result<ConfirmationToken, PolicyError> {
        if ttl_secs <= 0 {
            return Err(PolicyError::StorageFailure {
                operation: "issue_token",
                message: "ttl must be positive".into(),
            });
        }
        let record = self.load_record(revision_id)?;
        if record.status != RevisionStatus::Candidate {
            return Err(PolicyError::RevisionNotInExpectedStatus {
                revision_id: revision_id.clone(),
                actual: record.status,
                expected: "candidate",
            });
        }

        // Scope the token to the candidate's principal so
        // it can only be consumed against that user's activation.
        let principal = self.principal_of(revision_id)?;
        let token = self.ids.new_token();
        let now = self.clock.now_secs();
        let expires = now + ttl_secs;
        let payload = serde_json::json!({ "op": "activate", "revision_id": revision_id.as_str() })
            .to_string();

        let conn = lock_state(&self.conn);
        let store = MutationTokenStoreSqlite::new(&conn);
        store
            .issue_for(&principal, &token, &payload, now, expires)
            .map_err(|e| PolicyError::StorageFailure {
                operation: "issue_token",
                message: e.to_string(),
            })?;
        drop(conn);

        self.audit.emit(ActivationAuditEvent::TokenIssued {
            principal,
            revision_id: revision_id.as_str().to_string(),
            token: token.clone(),
            ttl_secs,
        });
        Ok(ConfirmationToken::from_string(token))
    }

    // ── activate ─────────────────────────────────────────────────────────────

    /// Activation with no base revision; production goes through
    /// [`Self::activate_over`].
    #[cfg(test)]
    pub(crate) fn activate(
        &self,
        revision_id: &RevisionId,
        token: &ConfirmationToken,
        correlation_id: &str,
    ) -> Result<ActivationOutcome, PolicyError> {
        self.activate_over(revision_id, token, correlation_id, None)
    }

    /// Activation of a write built from the rules named `base`
    /// ([`crate::production_rules_provider::base_revision_of`]): refused with
    /// [`PolicyError::RulesChangedElsewhere`] when they are no longer in force.
    /// Checked inside the gate, so a write that waited for another one sees it.
    pub(crate) fn activate_over(
        &self,
        revision_id: &RevisionId,
        token: &ConfirmationToken,
        correlation_id: &str,
        base: Option<&str>,
    ) -> Result<ActivationOutcome, PolicyError> {
        // Taken before the status check, so a second confirm of the same
        // revision waits and then finds it already active.
        let _pass = self
            .activation_gate
            .enter(self.activation_wait)
            .ok_or(PolicyError::ActivationBusy)?;
        let record = self.load_record(revision_id)?;
        if record.status != RevisionStatus::Candidate {
            return Err(PolicyError::RevisionNotInExpectedStatus {
                revision_id: revision_id.clone(),
                actual: record.status,
                expected: "candidate",
            });
        }

        // Derive the owning principal once; every storage
        // transition below is scoped to it.
        let principal = self.principal_of(revision_id)?;
        if let Some(base) = base {
            self.refuse_if_rules_moved(&principal, revision_id, base)?;
        }

        // Phase 1.
        let now = self.clock.now_secs();
        let phase1 =
            self.phase1_consume_and_mark(&principal, revision_id, token, correlation_id, now)?;

        // A shared owner book cannot be committed for only part of its
        // consumer set. Preserve the configured policy for independent books.
        let policy = match (phase1.configuration.enabled(), self.failure_policy()) {
            (true, ApplyFailurePolicy::BestEffort) => ApplyFailurePolicy::AllOrNothing,
            (_, policy) => policy,
        };
        self.audit.emit(ActivationAuditEvent::ActivationStarted {
            principal: principal.clone(),
            revision_id: revision_id.as_str().to_string(),
            attempt_id: phase1.attempt_id.clone(),
            previous_revision_id: phase1
                .previous_revision
                .as_ref()
                .map(|r| r.revision_id.clone()),
            sid_snapshot: phase1.sids.clone(),
            policy,
        });

        // Phase 2a — pre-flight (only PreFlightThenAllOrNothing).
        if matches!(policy, ApplyFailurePolicy::PreFlightThenAllOrNothing) {
            // A dispatcher that plans through the rules provider (Linux) must
            // plan with this revision; only this thread sees it, so nothing
            // enforces it before the check passes.
            let preview = {
                let conn = lock_state(&self.conn);
                crate::applying_revision_overlay::preview_on_this_thread(
                    &conn,
                    &principal,
                    &record.rules_json,
                )
            };
            let pre = self.run_pre_flight(
                &phase1.configuration,
                &principal,
                &phase1.sids,
                &record.rules_json,
            );
            drop(preview);
            if !pre.failures.is_empty() {
                self.audit.emit(ActivationAuditEvent::PreFlightFailed {
                    principal: principal.clone(),
                    revision_id: revision_id.as_str().to_string(),
                    sid_failures: pre.failures.clone(),
                });
                return self.phase3b_pre_flight_failed(
                    &principal,
                    revision_id,
                    &phase1,
                    pre.failures,
                    now,
                );
            }
            self.audit.emit(ActivationAuditEvent::PreFlightPassed {
                principal: principal.clone(),
                revision_id: revision_id.as_str().to_string(),
                sids: phase1.sids.clone(),
            });
        }

        // Phase 2b — apply per SID, re-checking divergence first. A user who
        // created their OWN revision between phase 1 and here is no longer
        // inheriting the baseline, and writing it to them now would replace
        // their policy with somebody else's — the same reasoning
        // `apply_target_sids` applies when it builds the set, applied again at
        // the moment it is used.
        let targets = self.still_inheriting(&phase1.configuration, &principal, &phase1.sids);
        // From here until the pointer commits, every rules read — route hooks,
        // reconcile ticks, the Linux enforcement pass — must see the revision
        // being applied, not the one it replaces.
        let overlay = {
            let conn = lock_state(&self.conn);
            crate::applying_revision_overlay::publish_activation(
                &conn,
                &principal,
                &record.rules_json,
                crate::per_sid_orchestrator::ActivationBookIdentity {
                    revision_id: revision_id.clone(),
                    attempt_id: phase1.attempt_id.clone(),
                },
            )
        };
        let mut phase2 = self.phase2_apply(
            &phase1.attempt_id,
            &principal,
            revision_id,
            &targets,
            &record.rules_json,
        );
        let observations = std::mem::take(&mut phase2.observations);
        let touched = phase2.touched();

        let committed = match policy {
            ApplyFailurePolicy::AllOrNothing | ApplyFailurePolicy::PreFlightThenAllOrNothing => {
                if !phase2.failed.is_empty() {
                    // The revert must restore the stored revision, so readers
                    // go back to it first.
                    drop(overlay);
                    let pre_flight_passed =
                        matches!(policy, ApplyFailurePolicy::PreFlightThenAllOrNothing);
                    let outcome = self.phase3b_revert_and_reject(
                        &principal,
                        revision_id,
                        &phase1,
                        &record.rules_json,
                        phase2,
                        pre_flight_passed,
                        now,
                    );
                    self.record_dispatch_observations(&observations);
                    return outcome;
                }
                self.phase3a_success(&principal, revision_id, &phase1, vec![], now)
            }
            ApplyFailurePolicy::BestEffort => {
                self.phase3a_success(&principal, revision_id, &phase1, phase2.failed, now)
            }
        };
        // Committed or not, the stored pointer is the truth from here on.
        drop(overlay);
        let outcome = committed.or_else(|error| {
            self.phase3a_unrecorded(&principal, revision_id, &phase1, &touched, error, now)
        });
        self.record_dispatch_observations(&observations);
        if record.source == RulesRevisionSource::Rollback {
            let drift_count = match &outcome {
                Ok(ActivationOutcome::Activated { .. }) => 0,
                Ok(ActivationOutcome::AppliedWithDrift { failed_sids, .. }) => failed_sids.len(),
                _ => return outcome,
            };
            // Both ends come from this commit while the activation gate is held.
            self.audit.emit(ActivationAuditEvent::RolledBack {
                principal,
                from_revision_id: phase1.previous_revision.map(|record| record.revision_id),
                to_revision_id: revision_id.as_str().to_string(),
                correlation_id: record.correlation_id,
                drift_count,
            });
        }
        outcome
    }

    // ── rollback_to ──────────────────────────────────────────────────────────

    /// Step 1 of the 2-step rollback flow: resolves
    /// `target` and inserts a fresh `Rollback`-source candidate carrying
    /// the target's content. Returns the new candidate's [`RevisionId`]
    /// so the caller can:
    ///
    /// 1. Call [`Self::issue_confirmation_token`] against the returned id.
    /// 2. Call [`Self::activate_over`] with that token.
    ///
    /// The split exists because [`Self::issue_confirmation_token`]
    /// validates the token against an existing candidate row — issuing
    /// before the candidate is inserted is impossible. The original
    /// single-call [`Self::rollback_to`] still exists as a convenience
    /// wrapper for service-internal callers that auto-issue with a short
    /// TTL; IPC handlers should use this 2-step API so the GUI can show
    /// the candidate and review summary before requesting the token.
    pub fn prepare_rollback_candidate(
        &self,
        principal: &str,
        target: RollbackTarget,
        correlation_id: &str,
    ) -> Result<RevisionId, PolicyError> {
        let target_record = self.resolve_rollback_target(principal, &target)?;

        let new_id = self.ids.new_revision_id();
        let now = self.clock.now_secs();
        let new_record = RevisionRecord {
            revision_id: new_id.as_str().to_string(),
            content_hash: target_record.content_hash.clone(),
            rules_json: target_record.rules_json.clone(),
            status: RevisionStatus::Candidate,
            source: RulesRevisionSource::Rollback,
            correlation_id: correlation_id.to_string(),
            created_at: now,
            activated_at: None,
            superseded_at: None,
            superseded_by: None,
            rejected_reason: None,
            review_summary_json: target_record.review_summary_json.clone(),
            risk_level: target_record.risk_level,
        };
        {
            let conn = lock_state(&self.conn);
            self.revisions_repo(&conn)
                .insert_candidate_for(principal, &new_record)
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "insert_candidate(rollback)",
                    message: e.to_string(),
                })?;
        }

        self.audit.emit(ActivationAuditEvent::RollbackRequested {
            principal: principal.to_string(),
            target: rollback_target_str(&target),
            correlation_id: correlation_id.to_string(),
        });

        Ok(new_id)
    }

    /// Convenience wrapper combining [`Self::prepare_rollback_candidate`],
    /// auto-issued [`ConfirmationToken`] (5-minute TTL), and
    /// [`Self::activate_over`]. Suitable for service-internal callers (e.g.
    /// crash recovery, automated rollback paths) that do not need to
    /// surface the candidate to a user before activation.
    ///
    /// IPC-driven user rollback flows MUST use the 2-step API to give the
    /// GUI a chance to render the review summary before token issuance.
    ///
    /// `pub(crate)` for single-channel enforcement,
    /// see [`Self::submit_candidate`].
    pub(crate) fn rollback_to(
        &self,
        principal: &str,
        target: RollbackTarget,
        correlation_id: &str,
    ) -> Result<ActivationOutcome, PolicyError> {
        self.rollback_to_over(principal, target, correlation_id, None)
    }

    /// [`Self::rollback_to`] for a write built from the rules named `base`
    /// (see [`Self::activate_over`]).
    pub(crate) fn rollback_to_over(
        &self,
        principal: &str,
        target: RollbackTarget,
        correlation_id: &str,
        base: Option<&str>,
    ) -> Result<ActivationOutcome, PolicyError> {
        let new_id = self.prepare_rollback_candidate(principal, target, correlation_id)?;
        let token = self.issue_confirmation_token(&new_id, 300)?;

        self.activate_over(&new_id, &token, correlation_id, base)
    }

    /// The revision [`Self::rollback_to`] would restore, verified the same
    /// way; `None` when there is no earlier revision. Writes nothing.
    pub(crate) fn rollback_target_for(
        &self,
        principal: &str,
        target: &RollbackTarget,
    ) -> Result<Option<RevisionRecord>, PolicyError> {
        match self.resolve_rollback_target(principal, target) {
            Ok(record) => Ok(Some(record)),
            Err(PolicyError::NoLastKnownGood) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // ── reset_principal_to_baseline ──────────────────────────────────────────

    /// Discard `principal`'s own per-SID rule revisions
    /// (active + history) so the provider's read-through resolves the
    /// admin baseline again. This is the "reset to my defaults" action:
    /// it does NOT touch the baseline, and after it the user transparently
    /// runs the baseline rules until they edit again (which re-diverges).
    ///
    /// Returns the number of revision rows removed (0 when the user had
    /// never diverged — already on baseline, a benign no-op). Refuses the
    /// baseline principal itself (handled in storage; surfaced as a
    /// `StorageFailure`), but the IPC path can never reach that: a
    /// user-scoped reset always targets the caller's own SID.
    ///
    /// `pub(crate)` for single-mutation-channel enforcement, like
    /// [`Self::submit_candidate`] — external callers go through the
    /// `MutationExecutor` trait.
    pub(crate) fn reset_principal_to_baseline(
        &self,
        principal: &str,
        correlation_id: &str,
    ) -> Result<usize, PolicyError> {
        // An activation of the same user mid-flight would otherwise commit its
        // pointer over a store already back on the baseline.
        let _pass = self
            .activation_gate
            .enter(self.activation_wait)
            .ok_or(PolicyError::ActivationBusy)?;
        let configuration = self.managed_policy_mutation_configuration()?;
        if configuration
            .effective_owner()
            .is_some_and(|owner| owner.as_stored() == principal)
            && self
                .current_active_for(nrr_storage::BASELINE_PRINCIPAL)?
                .is_none()
        {
            return Err(PolicyError::StorageFailure {
                operation: "managed_policy.reset_to_baseline",
                message: "the owner cannot reset the only effective managed-policy book".into(),
            });
        }
        let deleted = self.anchored(&crate::rules_anchor::AnchorScope::one(principal), || {
            let conn = lock_state(&self.conn);
            self.revisions_repo(&conn)
                .delete_all_revisions_for(principal)
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "delete_all_revisions(reset)",
                    message: e.to_string(),
                })
        })?;

        self.audit.emit(ActivationAuditEvent::ResetToBaseline {
            principal: principal.to_string(),
            deleted_revisions: deleted,
            correlation_id: correlation_id.to_string(),
        });

        Ok(deleted)
    }

    /// Runs `erase`, which deletes every user's rules history, with no
    /// activation in flight. Each user it left on the baseline is recorded as
    /// reset to it, so their clients re-read the rules; those are returned.
    pub(crate) fn erase_every_users_rules(
        &self,
        erase: &mut dyn FnMut(),
        correlation_id: &str,
    ) -> Result<Vec<String>, PolicyError> {
        let _pass = self
            .activation_gate
            .enter(self.activation_wait)
            .ok_or(PolicyError::ActivationBusy)?;
        let counts = || {
            let conn = lock_state(&self.conn);
            self.revisions_repo(&conn)
                .revision_counts()
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "revision_counts(erase)",
                    message: e.to_string(),
                })
        };
        let before = counts()?;
        self.anchored(&crate::rules_anchor::AnchorScope::Every, erase);
        // Judged by what is left, so a half-finished erase still reports the
        // users it did reset.
        let after = counts().unwrap_or_default();
        let mut reset = Vec::new();
        for (principal, deleted) in before {
            if principal == nrr_storage::BASELINE_PRINCIPAL
                || after.iter().any(|(p, _)| *p == principal)
            {
                continue;
            }
            self.audit.emit(ActivationAuditEvent::ResetToBaseline {
                principal: principal.clone(),
                deleted_revisions: deleted,
                correlation_id: correlation_id.to_string(),
            });
            reset.push(principal);
        }
        Ok(reset)
    }

    // ── readers ──────────────────────────────────────────────────────────────

    /// Read the lifecycle status of any revision by id. The mutation
    /// executor uses this after a content-hash dedup to decide whether the
    /// matched revision needs a fresh activation (`Candidate`), is already
    /// live (`Active` → no-op), or must be re-activated from a historical
    /// state (`Superseded` / `RolledBack`). `pub(crate)` keeps it inside
    /// the single-mutation-channel boundary like the other privileged
    /// methods.
    pub(crate) fn status_of(
        &self,
        revision_id: &RevisionId,
    ) -> Result<RevisionStatus, PolicyError> {
        Ok(self.load_record(revision_id)?.status)
    }

    pub fn current_active(&self) -> Result<Option<RevisionRecord>, PolicyError> {
        self.current_active_for(nrr_storage::BASELINE_PRINCIPAL)
    }

    /// The active revision for one `principal`.
    pub fn current_active_for(
        &self,
        principal: &str,
    ) -> Result<Option<RevisionRecord>, PolicyError> {
        let conn = lock_state(&self.conn);
        self.revisions_repo(&conn)
            .get_active_for(principal)
            .map_err(|e| PolicyError::StorageFailure {
                operation: "get_active",
                message: e.to_string(),
            })
    }

    /// The stored rules `principal` is under right now, as the rules provider
    /// resolves them (applying overlay, own revision, baseline read-through)
    /// but without its read-time expansions: the gate compares stored books.
    /// `None` on a storage error, which leaves the gate checking every rule.
    pub(crate) fn rules_json_in_force_for(&self, principal: &str) -> Option<String> {
        match self.own_rules_json_in_force_for(principal) {
            Ok(None) if principal != nrr_storage::BASELINE_PRINCIPAL => self
                .own_rules_json_in_force_for(nrr_storage::BASELINE_PRINCIPAL)
                .ok()
                .flatten(),
            found => found.ok().flatten(),
        }
    }

    /// `principal`'s own book in force, mid-activation included, with no
    /// read-through to the baseline: what a reset to the baseline discards.
    pub(crate) fn own_rules_json_in_force_for(
        &self,
        principal: &str,
    ) -> Result<Option<String>, String> {
        let conn = lock_state(&self.conn);
        if let Some(json) = crate::applying_revision_overlay::applying_for(&conn, principal) {
            return Ok(Some(json.to_string()));
        }
        self.revisions_repo(&conn)
            .get_active_for(principal)
            .map(|r| r.map(|r| r.rules_json))
            .map_err(|e| e.to_string())
    }

    /// The book `principal` is under right now, resolved as the rules provider
    /// resolves it; `Ok(None)` when there is none, `Err` on a storage error.
    pub(crate) fn book_in_force_for(
        &self,
        principal: &str,
    ) -> Result<Option<crate::production_rules_provider::BookInForce>, String> {
        let conn = lock_state(&self.conn);
        crate::production_rules_provider::book_in_force_for(&conn, principal)
    }

    /// The base a write by `principal` must name to be applied.
    pub(crate) fn base_revision_for(&self, principal: &str) -> Result<String, PolicyError> {
        let conn = lock_state(&self.conn);
        crate::production_rules_provider::base_revision_for(&conn, principal).map_err(|message| {
            PolicyError::StorageFailure {
                operation: "base_revision",
                message,
            }
        })
    }

    /// Refuse `revision_id` when the rules in force for `principal` are no
    /// longer `base`. The candidate is rejected, so it never reads as an edit
    /// still pending.
    fn refuse_if_rules_moved(
        &self,
        principal: &str,
        revision_id: &RevisionId,
        base: &str,
    ) -> Result<(), PolicyError> {
        if self.base_revision_for(principal)? == base {
            return Ok(());
        }
        let conn = lock_state(&self.conn);
        if let Err(e) = self.revisions_repo(&conn).mark_apply_failed_for(
            principal,
            revision_id.as_str(),
            nrr_shared::ipc_payloads::RULES_CHANGED_ELSEWHERE,
            self.clock.now_secs(),
        ) {
            tracing::warn!(
                target: "nrr::activation",
                revision_id = %revision_id,
                error = %e,
                "a write over moved rules could not be marked rejected",
            );
        }
        Err(PolicyError::RulesChangedElsewhere)
    }

    /// Whether `principal` runs the baseline: no revision of its own, active
    /// or mid-activation. `false` on a storage error.
    pub(crate) fn inherits_baseline(&self, principal: &str) -> bool {
        if principal == nrr_storage::BASELINE_PRINCIPAL {
            return false;
        }
        let conn = lock_state(&self.conn);
        crate::applying_revision_overlay::applying_for(&conn, principal).is_none()
            && matches!(
                self.revisions_repo(&conn).get_active_for(principal),
                Ok(None)
            )
    }

    pub fn last_known_good(&self) -> Result<Option<RevisionId>, PolicyError> {
        let conn = lock_state(&self.conn);
        let lkg = self.revisions_repo(&conn).last_known_good().map_err(|e| {
            PolicyError::StorageFailure {
                operation: "last_known_good",
                message: e.to_string(),
            }
        })?;
        match lkg {
            None => Ok(None),
            Some(rec) => Ok(Some(parse_revision_id(&rec.revision_id)?)),
        }
    }

    // ── Phase helpers ────────────────────────────────────────────────────────

    /// The revision id a token's payload was issued for. `None` when the
    /// payload is not the shape this coordinator writes — treated as "not this
    /// revision", never as "any revision".
    fn token_revision_of(payload_json: &str) -> Option<String> {
        serde_json::from_str::<serde_json::Value>(payload_json)
            .ok()?
            .get("revision_id")?
            .as_str()
            .map(str::to_owned)
    }

    // The three activation phases live in `activation_coordinator::phases`;
    // reading a revision back and trusting it lives in `::integrity`. Same
    // inherent impl, split across files.
}

/// The first rule `rules_json` adds or changes over `carried_rules_json` (the
/// book in force) whose shape enforcement cannot carry out.
///
/// The submission gate, shared by the coordinator and the executor's
/// previews. Deliberately NOT part of the decoder: stored revisions must keep
/// decoding, and an undecodable payload is the validator's refusal, not this
/// one's.
pub(crate) fn unsupported_rule_shape(
    rules_json: &str,
    carried_rules_json: Option<&str>,
) -> Option<(String, nrr_domain::rule_shape::UnsupportedShapeReason)> {
    let decode = |dto| {
        nrr_domain::rules_json_codec::decode(dto, nrr_domain::rules_file::HostPlatform::compiled())
            .ok()
            .map(|content| content.rule_book)
    };
    let book = nrr_shared::rules_json::from_canonical_string(rules_json)
        .ok()
        .and_then(decode)?;
    // An undecodable book in force spares nothing: the gate fails closed.
    let carried = carried_rules_json
        .and_then(|json| {
            crate::production_rules_provider::read_stored_rules(json, "rules-in-force").ok()
        })
        .and_then(decode);
    nrr_domain::rule_shape::first_unsupported_new(
        &book,
        carried.as_ref(),
        crate::wfp_codegen::current_rule_shape_support(),
    )
    .map(|(rule, reason)| (rule.id.as_str().to_string(), reason))
}

/// A network both routes name, unless the book in force already did: an old
/// book saved before the refusal must stay editable, its tie included.
pub(crate) fn network_on_both_routes(
    rules_json: &str,
    carried_rules_json: Option<&str>,
) -> Option<String> {
    tie_on_both_routes(
        rules_json,
        carried_rules_json,
        nrr_domain::validation::networks_on_both_routes,
    )
}

/// A program folder both routes name in the same form, unless the book in
/// force already did: the same tie as a network, spared the same way.
pub(crate) fn folder_on_both_routes(
    rules_json: &str,
    carried_rules_json: Option<&str>,
) -> Option<String> {
    tie_on_both_routes(
        rules_json,
        carried_rules_json,
        nrr_domain::validation::folders_on_both_routes,
    )
}

/// The first value `ties` finds on both routes of `rules_json` that the book
/// in force did not already hold.
fn tie_on_both_routes(
    rules_json: &str,
    carried_rules_json: Option<&str>,
    ties: fn(&nrr_domain::canonical::CanonicalRuleBook) -> Vec<String>,
) -> Option<String> {
    let decode = |dto| {
        nrr_domain::rules_json_codec::decode(dto, nrr_domain::rules_file::HostPlatform::compiled())
            .ok()
            .map(|content| content.rule_book)
    };
    let book = nrr_shared::rules_json::from_canonical_string(rules_json)
        .ok()
        .and_then(decode)?;
    let held: Vec<String> = carried_rules_json
        .and_then(|json| {
            crate::production_rules_provider::read_stored_rules(json, "rules-in-force").ok()
        })
        .and_then(decode)
        .map(|carried| ties(&carried))
        .unwrap_or_default();
    ties(&book).into_iter().find(|tie| !held.contains(tie))
}

/// The first rule whose text would break the rules file on export. `None` for
/// an undecodable payload: rejecting that is the codec's job, not this gate's.
pub(crate) fn control_character_in_rules(
    rules_json: &str,
) -> Option<nrr_shared::rules_json::ForbiddenFieldText> {
    let dto = nrr_shared::rules_json::from_canonical_string(rules_json).ok()?;
    nrr_shared::rules_json::first_forbidden_field_text(&dto)
}

/// The rules `rules_json` carries with a value the rules table marks as an
/// error, sparing a value the book in force (`carried_rules_json`) already
/// holds. A protected program or folder is not refused here: the rule is
/// accepted and withheld from enforcement (`protected_rules`). Like the shape
/// gate it is not the decoder's: a stored revision must keep decoding. Empty
/// for an undecodable payload, which the codec refuses.
pub(crate) fn rules_with_refused_values(
    rules_json: &str,
    carried_rules_json: Option<&str>,
) -> Vec<nrr_domain::rule_value_validation::RefusedRuleValue> {
    let parse = |json: &str| nrr_shared::rules_json::from_canonical_string(json).ok();
    let Some(book) = parse(rules_json) else {
        return Vec::new();
    };
    // An unreadable book in force spares nothing: the gate fails closed.
    let carried = carried_rules_json.and_then(parse);
    nrr_domain::rule_value_validation::rules_with_refused_values(&book, carried.as_ref())
}

/// Classifies a verified-history entry against the activation-integrity
/// gate: `None` when the row is trustworthy, `Some(reason)` otherwise.
/// A [`HmacVerification::Verified`] row still fails on an over-cap user
/// rule count — the cap is app policy, not a signature property.
fn classify_reject_reason(
    record: &RevisionRecord,
    verification: HmacVerification,
) -> Option<RevisionRejectReason> {
    match verification {
        HmacVerification::Verified => {
            let count = nrr_shared::rules_json::user_rule_count(&record.rules_json);
            (count > nrr_shared::rules_json::FREE_MAX_RULES).then_some(
                RevisionRejectReason::RuleCapExceeded {
                    user_rule_count: count,
                    cap: nrr_shared::rules_json::FREE_MAX_RULES,
                },
            )
        }
        HmacVerification::Unsigned => Some(RevisionRejectReason::Unsigned),
        HmacVerification::Tampered => Some(RevisionRejectReason::Tampered),
    }
}

// ── Internal phase outputs ────────────────────────────────────────────────────

struct Phase1Outcome {
    attempt_id: String,
    sids: Vec<String>,
    previous_revision: Option<RevisionRecord>,
    configuration: ManagedPolicyConfiguration,
    previous_managed_rules: Option<String>,
}

struct Phase2Outcome {
    succeeded: Vec<String>,
    failed: Vec<(String, String)>,
    observations: Vec<Phase2DispatchObservation>,
}

struct Phase2DispatchObservation {
    context: ApplyDispatchContext,
    receipt: ApplyDispatchReceipt,
    dispatch_ok: bool,
}

impl Phase2Outcome {
    /// Every SID phase 2 TOUCHED, not just the ones it finished: a failed
    /// apply may have installed part of its set before failing.
    fn touched(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        self.succeeded
            .iter()
            .chain(self.failed.iter().map(|(sid, _)| sid))
            .filter(|sid| seen.insert(sid.as_str()))
            .cloned()
            .collect()
    }
}

struct PreFlightOutcome {
    #[allow(dead_code)]
    warnings: Vec<PreFlightWarning>,
    failures: Vec<(String, String)>,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn parse_revision_id(s: &str) -> Result<RevisionId, PolicyError> {
    RevisionId::from_prefixed_string(s.to_string()).map_err(|e| PolicyError::StorageFailure {
        operation: "parse_revision_id",
        message: format!("{s:?}: {e}"),
    })
}

fn rollback_target_str(target: &RollbackTarget) -> String {
    match target {
        RollbackTarget::Lkg => "lkg".to_string(),
        RollbackTarget::Specific(id) => id.as_str().to_string(),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

mod integrity;
mod phases;
#[cfg(test)]
mod tests;
