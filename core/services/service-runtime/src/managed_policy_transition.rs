//! Coordinates durable managed-policy attempts. The platform port must keep
//! protection in force until an explicit, successful release, including when
//! an operation fails or the service stops. A journal phase is never proof
//! that the platform is protected.

use std::sync::Mutex;

use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::UserPrincipal;
use nrr_storage::managed_policy_transition::{
    BeginManagedPolicyTransition, ManagedPolicyRecoveryState, ManagedPolicyTransition,
    ManagedPolicyTransitionPhase, ManagedPolicyTransitionRepository, ManagedTransitionManifest,
};
use rusqlite::Connection;

use crate::managed_guard_scope::{compile_manifest, GuardDestination};

mod dns;
pub(crate) use dns::ManagedDnsAuthority;
pub use dns::{ManagedDnsBinding, ManagedDnsScope};

mod runtime;
pub use runtime::{ManagedExecutionBackend, ManagedTransitionRuntime};

/// Service-owned policy operations. Implementations must verify the live
/// platform state for the supplied snapshot, and must never release protection
/// on error or when the Rust handle is dropped.
pub trait ManagedTransitionPort {
    /// Capture a versioned, platform-specific fingerprint of the guard's
    /// execution context. It is correlation evidence, never release authority.
    fn capture_guard_context(&mut self) -> Result<[u8; 32], String> {
        Err("managed guard context is unavailable".into())
    }

    /// Resolve the exact owner as an eligible OS user. A syntactically valid
    /// principal is insufficient. Unsupported platforms must refuse selection.
    fn verify_owner(&mut self, _owner: &UserPrincipal) -> Result<(), String> {
        Err("managed owner identity verification is unavailable".into())
    }

    /// Attest continuity, live routes, DNS and packet enforcement since boot.
    /// A matching current filter inventory alone cannot establish continuity.
    fn verify_restart(
        &mut self,
        _snapshot: &ManagedPolicySnapshot,
        _manifest: &ManagedTransitionManifest,
    ) -> Result<(), String> {
        Err("managed restart evidence is unavailable".into())
    }

    /// Read-only capture of all affected OS principals and replayable old/new
    /// plans. Refuse unsupported scope or incomplete inputs before any change.
    fn capture_manifest(
        &mut self,
        previous: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
    ) -> Result<ManagedTransitionManifest, String>;
    /// Read-only preflight for platform limits and guard support. Reject a
    /// known unsupported scope before creating a durable pending attempt.
    fn validate_hold_scope(&mut self, _scope: &[GuardDestination]) -> Result<(), String> {
        Err("managed guard scope is unsupported by this platform".into())
    }
    /// Only new changes need admission. Recovery must remain available for
    /// attempts that were already journaled by an earlier service instance.
    fn validate_new_change(&mut self, _manifest: &ManagedTransitionManifest) -> Result<(), String> {
        Err("managed policy restart recovery is unavailable".into())
    }
    /// Install and verify a guard for the complete scope derived from the
    /// journal's pinned plans. An empty scope still requires independent
    /// confirmation that no platform mutation needs protection.
    fn hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
    ) -> Result<(), String>;
    /// Re-read the live guard immediately before changing routes or policy.
    /// A successful earlier hold call cannot prove the guard still exists.
    fn verify_hold(
        &mut self,
        _attempt: &ManagedPolicyTransition,
        _scope: &[GuardDestination],
    ) -> Result<(), String> {
        Err("managed guard verification is unavailable".into())
    }
    fn apply(
        &mut self,
        attempt: &ManagedPolicyTransition,
        snapshot: &ManagedPolicySnapshot,
    ) -> Result<(), String>;
    fn verify(
        &mut self,
        attempt: &ManagedPolicyTransition,
        snapshot: &ManagedPolicySnapshot,
    ) -> Result<(), String>;
    /// Also verify platform ownership and current protection before removing
    /// anything. The authorization only proves the coordinator's journal phase.
    fn release(&mut self, authorization: &ManagedReleaseAuthorization<'_>) -> Result<(), String>;
}

/// Created only after a fresh platform verification and journal reconciliation.
/// It does not attest ownership of OS objects or authorize arbitrary deletion.
pub struct ManagedReleaseAuthorization<'a> {
    attempt: &'a ManagedPolicyTransition,
    target: &'a ManagedPolicySnapshot,
}

impl<'a> ManagedReleaseAuthorization<'a> {
    fn reconciled(
        attempt: &'a ManagedPolicyTransition,
        target: &'a ManagedPolicySnapshot,
    ) -> Result<Self, TransitionError> {
        attempt.require_guard_binding().map_err(journal_error)?;
        let matches = match attempt.phase {
            ManagedPolicyTransitionPhase::Committed => target == &attempt.proposed,
            ManagedPolicyTransitionPhase::Restored => target == &attempt.previous,
            _ => false,
        };
        if !matches || attempt.manifest.is_none() {
            return Err(TransitionError::Precondition(
                "guard release requires a reconciled journal and its pinned target".into(),
            ));
        }
        attempt.validate_restart_capacity().map_err(journal_error)?;
        Ok(Self { attempt, target })
    }

    pub fn attempt(&self) -> &ManagedPolicyTransition {
        self.attempt
    }

    pub fn target(&self) -> &ManagedPolicySnapshot {
        self.target
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransitionError {
    Unauthorized,
    Precondition(String),
    Journal(String),
    JournalChanged,
    Platform { step: &'static str, detail: String },
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransitionOutcome {
    Applied,
    Recovered,
    Stable,
    Busy,
    StalePolicy,
    Unchanged,
}

/// The service must serialize calls with other policy writers. Only an
/// authenticated administrator's already-validated request may call change.
pub(crate) struct ManagedTransitionCoordinator<'a, P> {
    conn: &'a Mutex<Connection>,
    port: &'a mut P,
    dns: ManagedDnsAuthority,
}

impl<'a, P: ManagedTransitionPort> ManagedTransitionCoordinator<'a, P> {
    pub(crate) fn new(conn: &'a Mutex<Connection>, port: &'a mut P) -> Self {
        Self {
            conn,
            port,
            dns: ManagedDnsAuthority::default(),
        }
    }

    pub(crate) fn with_dns(mut self, dns: ManagedDnsAuthority) -> Self {
        self.dns = dns;
        self
    }

    fn finish(
        &self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
    ) -> Result<(), TransitionError> {
        let manifest = attempt
            .manifest
            .as_ref()
            .ok_or(TransitionError::JournalChanged)?;
        require_change(self.with_journal(|journal| {
            let finished = journal.finish(attempt.id)?;
            if finished {
                self.dns.finish(target, manifest);
            }
            Ok(finished)
        }))
    }

    fn capture_guard_context(&mut self) -> Result<[u8; 32], TransitionError> {
        let context = self
            .port
            .capture_guard_context()
            .map_err(platform_error("guard context"))?;
        if context == [0; 32] {
            return Err(TransitionError::Precondition(
                "invalid zero guard context".into(),
            ));
        }
        Ok(context)
    }

    fn verify_guard_context(
        &mut self,
        attempt: &ManagedPolicyTransition,
    ) -> Result<(), TransitionError> {
        let expected = *attempt
            .require_guard_binding()
            .and_then(|binding| binding.require_platform_context())
            .map_err(journal_error)?;
        if self.capture_guard_context()? != expected {
            return Err(TransitionError::Precondition(
                "managed guard platform context changed; recovery requires reconciliation".into(),
            ));
        }
        Ok(())
    }

    fn verify_live_hold(
        &mut self,
        attempt: &ManagedPolicyTransition,
        scope: &[GuardDestination],
        expected_phase: ManagedPolicyTransitionPhase,
    ) -> Result<ManagedPolicyTransition, TransitionError> {
        self.verify_guard_context(attempt)?;
        self.port
            .verify_hold(attempt, scope)
            .map_err(platform_error("verify hold"))?;
        // The platform read can take time or call back into service state.
        // Re-read the journal afterwards, before trusting the hold for a write.
        let current = match self
            .with_journal(|journal| journal.recovery_state())
            .map_err(journal_error)?
        {
            ManagedPolicyRecoveryState::ReconcileCommitted(record)
            | ManagedPolicyRecoveryState::RestorePrevious(record) => record,
            ManagedPolicyRecoveryState::Stable(_) => return Err(TransitionError::JournalChanged),
        };
        let mut identity = current.clone();
        identity.phase = attempt.phase;
        identity.updated_at_ms = attempt.updated_at_ms;
        if current.phase != expected_phase
            || current.updated_at_ms < attempt.updated_at_ms
            || identity != *attempt
        {
            return Err(TransitionError::JournalChanged);
        }
        Ok(current)
    }

    /// Keep the shared database lock only for journal operations. Platform
    /// callbacks may themselves read service state while applying a policy.
    fn with_journal<T>(
        &self,
        operation: impl FnOnce(
            &ManagedPolicyTransitionRepository<'_>,
        ) -> nrr_storage::error::StorageResult<T>,
    ) -> nrr_storage::error::StorageResult<T> {
        let conn = crate::state_lock::lock_state(self.conn);
        operation(&ManagedPolicyTransitionRepository::new(&conn))
    }

    fn verify_and_release(
        &mut self,
        attempt: &ManagedPolicyTransition,
        target: &ManagedPolicySnapshot,
    ) -> Result<(), TransitionError> {
        self.verify_guard_context(attempt)?;
        self.port
            .verify(attempt, target)
            .map_err(platform_error("verify"))?;
        if let Some(owner) = target.effective_owner() {
            self.port
                .verify_owner(owner)
                .map_err(TransitionError::Precondition)?;
        }
        let current = match self
            .with_journal(|journal| journal.recovery_state())
            .map_err(journal_error)?
        {
            ManagedPolicyRecoveryState::ReconcileCommitted(record)
            | ManagedPolicyRecoveryState::RestorePrevious(record) => record,
            ManagedPolicyRecoveryState::Stable(_) => return Err(TransitionError::JournalChanged),
        };
        if &current != attempt {
            return Err(TransitionError::JournalChanged);
        }
        let authorization = ManagedReleaseAuthorization::reconciled(&current, target)?;
        let scope = scope_for_attempt(&current)?;
        self.verify_live_hold(&current, &scope, current.phase)?;
        self.port
            .release(&authorization)
            .map_err(platform_error("release"))
    }

    pub(crate) fn change(
        &mut self,
        administrator: &UserPrincipal,
        expected: &ManagedPolicySnapshot,
        next: &ManagedPolicyConfiguration,
        now_ms: i64,
    ) -> Result<TransitionOutcome, TransitionError> {
        if !administrator.has_valid_os_user_key() {
            return Err(TransitionError::Unauthorized);
        }
        if now_ms < 0 {
            return Err(TransitionError::Precondition(
                "invalid transition time".into(),
            ));
        }
        // Avoid requiring a platform capture for requests that cannot change
        // policy. prepare() still rechecks the journal after the capture.
        match self
            .with_journal(|journal| journal.recovery_state())
            .map_err(journal_error)?
        {
            ManagedPolicyRecoveryState::Stable(current) => {
                if &current != expected {
                    return Ok(TransitionOutcome::StalePolicy);
                }
                if current.configuration() == next {
                    return Ok(TransitionOutcome::Unchanged);
                }
            }
            _ => return Ok(TransitionOutcome::Busy),
        }
        // Disabling an existing policy must remain possible if its owner was
        // removed. Selecting a different owner or enabling management needs
        // a fresh OS identity check, even for an already stored selection.
        let owner_to_verify =
            if next.enabled() || next.selected_owner() != expected.selected_owner() {
                next.selected_owner()
            } else {
                None
            };
        if let Some(owner) = owner_to_verify {
            self.port
                .verify_owner(owner)
                .map_err(TransitionError::Precondition)?;
        }
        let manifest = self
            .port
            .capture_manifest(expected, next)
            .map_err(platform_error("capture"))?;
        // Capture again before writing the journal. A changed subject set or
        // plan invalidates the first reading even if the policy revision did
        // not change. The platform must still verify the installed guard and
        // plans after applying; matching captures cannot prove OS state.
        let confirmed = self
            .port
            .capture_manifest(expected, next)
            .map_err(platform_error("capture"))?;
        if confirmed != manifest {
            return Err(TransitionError::Precondition(
                "managed policy inputs changed during capture".into(),
            ));
        }
        // Reject unsupported or unbounded changes before creating a journal
        // entry or asking the platform to mutate anything.
        let scope = compile_manifest(&manifest).map_err(TransitionError::Precondition)?;
        self.port
            .validate_new_change(&manifest)
            .map_err(TransitionError::Precondition)?;
        self.port
            .validate_hold_scope(&scope)
            .map_err(TransitionError::Precondition)?;
        if let Some(owner) = owner_to_verify {
            self.port
                .verify_owner(owner)
                .map_err(TransitionError::Precondition)?;
        }
        let guard_context = self.capture_guard_context()?;
        let attempt = match self
            .with_journal(|journal| {
                let result = journal.prepare_bound(
                    administrator,
                    expected,
                    next,
                    &manifest,
                    guard_context,
                    now_ms,
                )?;
                if matches!(result, BeginManagedPolicyTransition::Prepared(_)) {
                    self.dns.hold();
                }
                Ok(result)
            })
            .map_err(journal_error)?
        {
            BeginManagedPolicyTransition::Prepared(attempt) => attempt,
            BeginManagedPolicyTransition::Busy => return Ok(TransitionOutcome::Busy),
            BeginManagedPolicyTransition::StalePolicy => return Ok(TransitionOutcome::StalePolicy),
            BeginManagedPolicyTransition::Unchanged => return Ok(TransitionOutcome::Unchanged),
        };
        let scope = scope_for_attempt(&attempt)?;
        self.port
            .validate_hold_scope(&scope)
            .map_err(TransitionError::Precondition)?;
        self.verify_guard_context(&attempt)?;
        self.port
            .hold(&attempt, &scope)
            .map_err(platform_error("hold"))?;
        require_change(self.with_journal(|journal| journal.mark_guarded(attempt.id, now_ms)))?;
        require_change(self.with_journal(|journal| journal.begin_apply(attempt.id, now_ms)))?;
        // Native plan operations must see the journal row that authorized them.
        let attempt =
            self.verify_live_hold(&attempt, &scope, ManagedPolicyTransitionPhase::Applying)?;
        self.port
            .apply(&attempt, &attempt.proposed)
            .map_err(platform_error("apply"))?;
        self.port
            .verify(&attempt, &attempt.proposed)
            .map_err(platform_error("verify"))?;
        // Applying policy can disturb the platform guard. Never publish a
        // transition whose hold disappeared during application or verification.
        self.verify_live_hold(&attempt, &scope, ManagedPolicyTransitionPhase::Applying)?;
        if let Some(owner) = owner_to_verify {
            self.port
                .verify_owner(owner)
                .map_err(TransitionError::Precondition)?;
        }
        require_change(self.with_journal(|journal| journal.mark_verified(attempt.id, now_ms)))?;
        require_change(self.with_journal(|journal| {
            let committed = journal.commit(attempt.id, now_ms)?;
            if committed {
                // Invalidate readers of the old effective book while the state
                // lock and native guard still cover this publication.
                crate::production_rules_provider::note_managed_policy_changed();
            }
            Ok(committed)
        }))?;
        let committed = match self
            .with_journal(|journal| journal.recovery_state())
            .map_err(journal_error)?
        {
            ManagedPolicyRecoveryState::ReconcileCommitted(record) if record.id == attempt.id => {
                record
            }
            _ => return Err(TransitionError::JournalChanged),
        };
        self.verify_and_release(&committed, &committed.proposed)?;
        self.finish(&committed, &committed.proposed)?;
        Ok(TransitionOutcome::Applied)
    }

    fn recover_stable(
        &mut self,
        snapshot: &ManagedPolicySnapshot,
    ) -> Result<TransitionOutcome, TransitionError> {
        self.dns.hold();
        let owner = snapshot
            .effective_owner()
            .ok_or(TransitionError::JournalChanged)?;
        let pinned = self
            .with_journal(|journal| journal.stable_manifest(snapshot))
            .map_err(journal_error)?
            .ok_or_else(|| TransitionError::Precondition("missing managed restart plan".into()))?;
        crate::managed_policy_manifest::decode(&pinned).map_err(TransitionError::Precondition)?;
        let context = self.capture_guard_context()?;
        self.check_restart_target(snapshot, owner, &pinned)?;
        self.port
            .verify_restart(snapshot, &pinned)
            .map_err(platform_error("verify restart"))?;
        self.check_restart_target(snapshot, owner, &pinned)?;
        if self.capture_guard_context()? != context {
            return Err(TransitionError::Precondition(
                "managed restart context changed".into(),
            ));
        }
        // No release or write is permitted on this read-only recovery path.
        require_change(self.with_journal(|journal| {
            if journal.stable_manifest(snapshot)?.as_ref() != Some(&pinned) {
                return Ok(false);
            }
            crate::production_rules_provider::note_managed_policy_changed();
            self.dns.finish(snapshot, &pinned);
            Ok(true)
        }))?;
        Ok(TransitionOutcome::Recovered)
    }

    fn check_restart_target(
        &mut self,
        snapshot: &ManagedPolicySnapshot,
        owner: &UserPrincipal,
        pinned: &ManagedTransitionManifest,
    ) -> Result<(), TransitionError> {
        self.port
            .verify_owner(owner)
            .map_err(TransitionError::Precondition)?;
        let observed = self
            .port
            .capture_manifest(snapshot, snapshot.configuration())
            .map_err(platform_error("restart capture"))?;
        if &observed != pinned {
            return Err(TransitionError::Precondition(
                "managed restart subjects or plans changed".into(),
            ));
        }
        Ok(())
    }

    /// Re-establish protection even when the journal says a guard was held.
    /// Failures leave the attempt pending and never implicitly release it.
    pub(crate) fn recover(&mut self, now_ms: i64) -> Result<TransitionOutcome, TransitionError> {
        if now_ms < 0 {
            return Err(TransitionError::Precondition(
                "invalid transition time".into(),
            ));
        }
        let recovery = self
            .with_journal(|journal| journal.recovery_state())
            .map_err(|error| {
                self.dns.hold();
                journal_error(error)
            })?;
        let (attempt, target, restore) = match recovery {
            ManagedPolicyRecoveryState::Stable(snapshot) if !snapshot.enabled() => {
                self.dns.independent(&snapshot);
                return Ok(TransitionOutcome::Stable);
            }
            ManagedPolicyRecoveryState::Stable(snapshot) => return self.recover_stable(&snapshot),
            ManagedPolicyRecoveryState::RestorePrevious(record) => {
                let target = record.previous.clone();
                (record, target, true)
            }
            ManagedPolicyRecoveryState::ReconcileCommitted(record) => {
                // The old process may have stopped between the durable commit
                // and notification. Re-publish before touching the guard.
                crate::production_rules_provider::note_managed_policy_changed();
                let target = record.proposed.clone();
                (record, target, false)
            }
        };
        self.dns.hold();
        if attempt.manifest.is_none() {
            return Err(TransitionError::Precondition(
                "the transition has no pinned manifest; manual recovery is required".into(),
            ));
        }
        let scope = scope_for_attempt(&attempt)?;
        self.port
            .validate_hold_scope(&scope)
            .map_err(TransitionError::Precondition)?;
        self.verify_guard_context(&attempt)?;
        self.port
            .hold(&attempt, &scope)
            .map_err(platform_error("hold"))?;
        self.verify_live_hold(&attempt, &scope, attempt.phase)?;
        self.port
            .apply(&attempt, &target)
            .map_err(platform_error("apply"))?;
        self.port
            .verify(&attempt, &target)
            .map_err(platform_error("verify"))?;
        // Restoration is not complete while the live hold is missing.
        self.verify_live_hold(&attempt, &scope, attempt.phase)?;
        if restore && attempt.phase != ManagedPolicyTransitionPhase::Restored {
            require_change(self.with_journal(|journal| journal.mark_restored(attempt.id, now_ms)))?;
        }
        let reconciled = match self
            .with_journal(|journal| journal.recovery_state())
            .map_err(journal_error)?
        {
            ManagedPolicyRecoveryState::RestorePrevious(record)
                if restore
                    && record.id == attempt.id
                    && record.phase == ManagedPolicyTransitionPhase::Restored =>
            {
                record
            }
            ManagedPolicyRecoveryState::ReconcileCommitted(record)
                if !restore && record.id == attempt.id =>
            {
                record
            }
            _ => return Err(TransitionError::JournalChanged),
        };
        // The journal write can outlive the platform observation. Verify again
        // immediately before releasing the guard, as in the normal change path.
        self.verify_and_release(&reconciled, &target)?;
        self.finish(&reconciled, &target)?;
        Ok(TransitionOutcome::Recovered)
    }
}

fn scope_for_attempt(
    attempt: &ManagedPolicyTransition,
) -> Result<Vec<GuardDestination>, TransitionError> {
    let manifest = attempt.manifest.as_ref().ok_or_else(|| {
        TransitionError::Precondition("the transition has no pinned manifest".into())
    })?;
    compile_manifest(manifest).map_err(TransitionError::Precondition)
}

fn journal_error(error: impl std::fmt::Display) -> TransitionError {
    TransitionError::Journal(error.to_string())
}

fn platform_error(step: &'static str) -> impl FnOnce(String) -> TransitionError {
    move |detail| TransitionError::Platform { step, detail }
}

fn require_change(result: nrr_storage::error::StorageResult<bool>) -> Result<(), TransitionError> {
    if result.map_err(journal_error)? {
        Ok(())
    } else {
        Err(TransitionError::JournalChanged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::managed_policy_transition::{
        ManagedPolicyRecoveryState, ManagedPolicyTransitionRepository,
    };
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    use crate::dns_resolver_ports::RememberedBooks;
    use crate::per_sid_orchestrator::{ActiveRulesSnapshot, RulesProvider};

    fn native_principal(id: u32) -> UserPrincipal {
        use nrr_domain::rules_file::HostPlatform;
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("SID")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    #[derive(Default)]
    struct Port {
        events: Vec<&'static str>,
        held: bool,
        fail_capture: bool,
        restart_attested: bool,
        fail_guard_context: bool,
        guard_context_reads: usize,
        drift_guard_context_at: Option<usize>,
        invalid_manifest: bool,
        unsupported_scope: bool,
        capture_host: bool,
        held_scope: Vec<GuardDestination>,
        owner_checks: usize,
        fail_owner_at: Option<usize>,
        drift_on_second_capture: bool,
        capture_count: usize,
        fail_hold: bool,
        lose_hold_after_install: bool,
        fail_release: bool,
        fail_verify: bool,
        fail_verify_at: Option<usize>,
        lose_hold_after_verify_at: Option<usize>,
        verify_count: usize,
        applied: Vec<ManagedPolicySnapshot>,
        plan_phases: Vec<ManagedPolicyTransitionPhase>,
        finish_during_final_verify: Option<std::sync::Arc<Mutex<Connection>>>,
        retire_during_hold_read: Option<std::sync::Arc<Mutex<Connection>>>,
        books_at_release: Option<RememberedBooks>,
    }

    impl ManagedTransitionPort for Port {
        fn verify_restart(
            &mut self,
            _: &ManagedPolicySnapshot,
            _: &ManagedTransitionManifest,
        ) -> Result<(), String> {
            if self.restart_attested {
                Ok(())
            } else {
                Err("no live protection evidence".into())
            }
        }

        fn validate_new_change(&mut self, _: &ManagedTransitionManifest) -> Result<(), String> {
            Ok(())
        }

        fn capture_guard_context(&mut self) -> Result<[u8; 32], String> {
            self.guard_context_reads += 1;
            if self.fail_guard_context {
                Err("guard context unavailable".into())
            } else if self.drift_guard_context_at == Some(self.guard_context_reads) {
                Ok([8; 32])
            } else {
                Ok([7; 32])
            }
        }

        fn validate_hold_scope(&mut self, _: &[GuardDestination]) -> Result<(), String> {
            if self.unsupported_scope {
                Err("platform cannot hold this scope".into())
            } else {
                Ok(())
            }
        }

        fn verify_owner(&mut self, owner: &UserPrincipal) -> Result<(), String> {
            self.owner_checks += 1;
            if self.fail_owner_at != Some(self.owner_checks)
                && owner == &UserPrincipal::from_linux_uid(1001)
            {
                Ok(())
            } else {
                Err("owner is not an eligible OS user".into())
            }
        }

        fn capture_manifest(
            &mut self,
            _: &ManagedPolicySnapshot,
            _: &ManagedPolicyConfiguration,
        ) -> Result<ManagedTransitionManifest, String> {
            use nrr_platform_api::enforcement::{
                managed_plan, AppScope, Coverage, DstMatch, EgressConstraint, EnforcementPlan,
                FlowMatch, FlowRule, Precedence, PrecedenceClass, PrincipalScope, Verdict,
            };
            use nrr_storage::managed_policy_transition::ManagedTransitionSubject;
            self.capture_count += 1;
            if self.fail_capture {
                return Err("platform capture unavailable".into());
            }
            let principal =
                native_principal(if self.drift_on_second_capture && self.capture_count > 1 {
                    1002
                } else {
                    1001
                });
            let plan = EnforcementPlan {
                principal: principal.clone(),
                flows: Vec::new(),
                routes: Vec::new(),
                policy_rules: Vec::new(),
            };
            let mut proposed = plan.clone();
            if self.capture_host {
                proposed.flows.push(FlowRule {
                    verdict: Verdict::Block,
                    precedence: Precedence {
                        class: PrecedenceClass::KillSwitchBlock,
                        ordinal: 1,
                    },
                    flow: FlowMatch {
                        dst: DstMatch::HostV4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                        dst_port: None,
                        protocol: None,
                    },
                    principal: PrincipalScope::User(principal.clone()),
                    app: AppScope::Any,
                    egress: EgressConstraint::Any,
                    coverage: Coverage::AllPackets,
                    observed_by_program: false,
                });
            }
            ManagedTransitionManifest::new(
                if self.invalid_manifest {
                    "invalid-v1"
                } else {
                    "neutral-enforcement-v1"
                }
                .into(),
                vec![ManagedTransitionSubject {
                    principal,
                    previous_plan: managed_plan::encode(&plan)?,
                    proposed_plan: managed_plan::encode(&proposed)?,
                }],
            )
            .map_err(|error| error.to_string())
        }

        fn hold(
            &mut self,
            _: &ManagedPolicyTransition,
            scope: &[GuardDestination],
        ) -> Result<(), String> {
            self.held_scope = scope.to_vec();
            self.events.push("hold");
            if self.fail_hold {
                return Err("guard unavailable".into());
            }
            self.held = !self.lose_hold_after_install;
            Ok(())
        }

        fn verify_hold(
            &mut self,
            _: &ManagedPolicyTransition,
            _: &[GuardDestination],
        ) -> Result<(), String> {
            if let Some(conn) = self.retire_during_hold_read.take() {
                crate::state_lock::lock_state(&conn)
                    .execute("DELETE FROM managed_policy_transition", [])
                    .expect("simulate concurrent journal retirement");
            }
            if self.held {
                Ok(())
            } else {
                Err("guard disappeared".into())
            }
        }

        fn apply(
            &mut self,
            attempt: &ManagedPolicyTransition,
            snapshot: &ManagedPolicySnapshot,
        ) -> Result<(), String> {
            assert!(self.held);
            assert!(attempt.manifest.is_some());
            self.events.push("apply");
            self.plan_phases.push(attempt.phase);
            self.applied.push(snapshot.clone());
            Ok(())
        }

        fn verify(
            &mut self,
            attempt: &ManagedPolicyTransition,
            _: &ManagedPolicySnapshot,
        ) -> Result<(), String> {
            assert!(self.held || self.lose_hold_after_verify_at.is_some());
            assert!(attempt.manifest.is_some());
            self.events.push("verify");
            self.plan_phases.push(attempt.phase);
            self.verify_count += 1;
            if self.verify_count == 2 {
                if let Some(conn) = &self.finish_during_final_verify {
                    assert!(ManagedPolicyTransitionRepository::new(
                        &crate::state_lock::lock_state(conn)
                    )
                    .finish(attempt.id)
                    .expect("simulate concurrent journal retirement"));
                }
            }
            if self.fail_verify || self.fail_verify_at == Some(self.verify_count) {
                Err("verification unavailable".into())
            } else {
                if self.lose_hold_after_verify_at == Some(self.verify_count) {
                    self.held = false;
                }
                Ok(())
            }
        }

        fn release(
            &mut self,
            authorization: &ManagedReleaseAuthorization<'_>,
        ) -> Result<(), String> {
            assert!(authorization.attempt().manifest.is_some());
            assert!(
                authorization.target() == &authorization.attempt().previous
                    || authorization.target() == &authorization.attempt().proposed
            );
            assert!(self.held);
            if let Some(books) = &self.books_at_release {
                assert!(
                    books.book_of("unix:uid:1001").is_some(),
                    "the policy book read at release still uses the old configuration"
                );
            }
            self.events.push("release");
            if self.fail_release {
                return Err("release unavailable".into());
            }
            self.held = false;
            Ok(())
        }
    }

    fn state() -> Mutex<Connection> {
        let runner = SqliteMigrationRunner::for_state_db(
            Connection::open_in_memory().expect("open database"),
        );
        runner.run_pending_migrations().expect("migrate");
        Mutex::new(runner.into_connection())
    }

    fn policy() -> ManagedPolicyConfiguration {
        ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(1001)))
            .expect("owner")
    }

    #[test]
    fn managed_release_refuses_legacy_attempt_too_large_for_restart_record() {
        use nrr_storage::managed_policy_transition::ManagedTransitionSubject;

        let db = state();
        let conn = crate::state_lock::lock_state(&db);
        let old = ManagedPolicyRepository::new(&conn).get().expect("old");
        let proposed = policy();
        let manifest = |size| {
            ManagedTransitionManifest::new(
                "test-v1".into(),
                (1001..1010)
                    .map(|id| ManagedTransitionSubject {
                        principal: native_principal(id),
                        previous_plan: vec![1],
                        proposed_plan: vec![2; size],
                    })
                    .collect(),
            )
            .expect("the original two-sided journal fits")
        };
        let BeginManagedPolicyTransition::Prepared(mut record) =
            ManagedPolicyTransitionRepository::new(&conn)
                .prepare_bound(
                    &UserPrincipal::from_linux_uid(0),
                    &old,
                    &proposed,
                    &manifest(1),
                    [1; 32],
                    1,
                )
                .expect("prepare")
        else {
            panic!("expected prepared transition")
        };
        record.phase = ManagedPolicyTransitionPhase::Committed;
        assert!(ManagedReleaseAuthorization::reconciled(&record, &record.proposed).is_ok());
        // A pre-upgrade journal could fit a large proposed plan plus a tiny
        // previous plan, but could not retain two copies of the chosen side.
        record.manifest = Some(manifest(256 * 1024));
        assert!(
            ManagedReleaseAuthorization::reconciled(&record, &record.proposed).is_err(),
            "must discover an unretainable plan before releasing the guard"
        );
    }

    #[test]
    fn managed_dns_is_not_published_by_a_commit_without_verified_release() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_release: true,
            ..Port::default()
        };
        let dns = ManagedDnsAuthority::default();
        let mut coordinator =
            ManagedTransitionCoordinator::new(&conn, &mut port).with_dns(dns.clone());
        assert!(coordinator
            .change(&UserPrincipal::from_linux_uid(0), &before, &policy(), 10)
            .is_err());
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("pending"),
            ManagedPolicyRecoveryState::ReconcileCommitted(_)
        ));
        let users = || Some(vec![native_principal(1001).as_stored().to_owned()]);
        assert!(matches!(dns.scope(users), ManagedDnsScope::Unavailable));
        port.fail_release = false;
        let mut retry = ManagedTransitionCoordinator::new(&conn, &mut port).with_dns(dns.clone());
        assert_eq!(retry.recover(11), Ok(TransitionOutcome::Recovered));
        assert!(matches!(dns.scope(users), ManagedDnsScope::Shared(_)));
        let fresh = ManagedDnsAuthority::default();
        assert!(ManagedTransitionCoordinator::new(&conn, &mut port)
            .with_dns(fresh.clone())
            .recover(12)
            .is_err());
        assert!(matches!(fresh.scope(users), ManagedDnsScope::Unavailable));
    }

    #[test]
    fn invalid_recovery_time_cannot_touch_the_platform_or_journal() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let next = policy();
        let mut port = Port::default();
        let manifest = port.capture_manifest(&before, &next).expect("manifest");
        {
            let db = crate::state_lock::lock_state(&conn);
            assert!(matches!(
                ManagedPolicyTransitionRepository::new(&db)
                    .prepare_bound(
                        &UserPrincipal::from_linux_uid(0),
                        &before,
                        &next,
                        &manifest,
                        [7; 32],
                        10,
                    )
                    .expect("prepare"),
                BeginManagedPolicyTransition::Prepared(_)
            ));
        }
        let prior = ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
            .recovery_state()
            .expect("journal");
        assert!(matches!(
            ManagedTransitionCoordinator::new(&conn, &mut port).recover(-1),
            Err(TransitionError::Precondition(_))
        ));
        assert!(port.events.is_empty());
        assert!(port.applied.is_empty());
        assert!(!port.held);
        assert_eq!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            prior
        );
    }

    #[test]
    fn unsupported_manifest_is_rejected_before_journaling_or_holding() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            invalid_manifest: true,
            ..Port::default()
        };
        assert!(matches!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                10,
            ),
            Err(TransitionError::Precondition(_))
        ));
        assert!(port.events.is_empty());
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::Stable(_)
        ));
    }

    #[test]
    fn missing_guard_context_cannot_start_a_transition() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_guard_context: true,
            ..Port::default()
        };
        assert!(ManagedTransitionCoordinator::new(&conn, &mut port)
            .change(&UserPrincipal::from_linux_uid(0), &before, &policy(), 10)
            .is_err());
        assert!(port.events.is_empty());
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::Stable(_)
        ));
    }

    #[test]
    fn a_guard_lost_after_installation_cannot_allow_policy_mutation() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            lose_hold_after_install: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(result.is_err());
        assert!(port.applied.is_empty());
        assert!(!port.events.contains(&"release"));
    }

    #[test]
    fn retired_journal_during_hold_read_cannot_allow_policy_mutation() {
        let conn = std::sync::Arc::new(state());
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            retire_during_hold_read: Some(std::sync::Arc::clone(&conn)),
            ..Port::default()
        };
        assert!(ManagedTransitionCoordinator::new(&conn, &mut port)
            .change(&UserPrincipal::from_linux_uid(0), &before, &policy(), 10)
            .is_err());
        assert!(port.applied.is_empty(), "retired attempt must not apply");
        assert!(port.held, "uncertain state must retain the hold");
        assert!(!port.events.contains(&"release"));
    }

    #[test]
    fn changed_guard_context_never_releases_the_hold() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            drift_guard_context_at: Some(4),
            ..Port::default()
        };
        assert!(ManagedTransitionCoordinator::new(&conn, &mut port)
            .change(&UserPrincipal::from_linux_uid(0), &before, &policy(), 10)
            .is_err());
        assert!(port.held);
        assert!(!port.events.contains(&"release"));
    }

    #[test]
    fn a_legacy_attempt_without_platform_context_cannot_recover_automatically() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let next = policy();
        let mut port = Port::default();
        let manifest = port.capture_manifest(&before, &next).expect("manifest");
        {
            let db = crate::state_lock::lock_state(&conn);
            ManagedPolicyTransitionRepository::new(&db)
                .prepare(
                    &UserPrincipal::from_linux_uid(0),
                    &before,
                    &next,
                    &manifest,
                    10,
                )
                .expect("legacy attempt");
        }
        assert!(ManagedTransitionCoordinator::new(&conn, &mut port)
            .recover(11)
            .is_err());
        assert!(port.events.is_empty());
        assert!(!port.held);
    }

    #[test]
    fn unsupported_platform_scope_is_rejected_before_journaling() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            unsupported_scope: true,
            capture_host: true,
            ..Port::default()
        };
        assert!(matches!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                10,
            ),
            Err(TransitionError::Precondition(_))
        ));
        assert!(port.events.is_empty());
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::Stable(_)
        ));
    }

    #[test]
    fn hold_receives_the_scope_from_the_pinned_journal() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            capture_host: true,
            ..Port::default()
        };
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                10,
            ),
            Ok(TransitionOutcome::Applied)
        );
        assert_eq!(port.held_scope.len(), 1);
        assert_eq!(port.held_scope[0].principal, native_principal(1001));
        assert_eq!(
            port.held_scope[0].destination,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))
        );
    }

    #[test]
    fn recovery_never_holds_an_unrecognized_pinned_manifest() {
        let conn = state();
        let mut port = Port {
            invalid_manifest: true,
            ..Port::default()
        };
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let next = policy();
        let manifest = port
            .capture_manifest(&before, &next)
            .expect("opaque manifest");
        {
            let db = crate::state_lock::lock_state(&conn);
            ManagedPolicyTransitionRepository::new(&db)
                .prepare_bound(
                    &UserPrincipal::from_linux_uid(0),
                    &before,
                    &next,
                    &manifest,
                    [7; 32],
                    10,
                )
                .expect("legacy attempt");
        }
        assert!(matches!(
            ManagedTransitionCoordinator::new(&conn, &mut port).recover(11),
            Err(TransitionError::Precondition(_))
        ));
        assert!(port.events.is_empty());
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("pending journal"),
            ManagedPolicyRecoveryState::RestorePrevious(_)
        ));
    }

    struct CommittedRules(Arc<Mutex<Connection>>);

    impl RulesProvider for CommittedRules {
        fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
            ManagedPolicyRepository::new(&crate::state_lock::lock_state(&self.0))
                .get()
                .expect("current policy")
                .enabled()
                .then(ActiveRulesSnapshot::default)
        }
    }

    fn remember_independent_book(conn: &Arc<Mutex<Connection>>) -> RememberedBooks {
        let books = RememberedBooks::new(Arc::new(CommittedRules(Arc::clone(conn))));
        assert!(books.book_of("unix:uid:1001").is_none());
        books
    }

    #[test]
    fn managed_book_cache_invalidates_before_guard_release() {
        let conn = Arc::new(state());
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            books_at_release: Some(remember_independent_book(&conn)),
            ..Port::default()
        };
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                10,
            ),
            Ok(TransitionOutcome::Applied)
        );
    }

    #[test]
    fn managed_book_cache_invalidates_on_commit_even_when_final_verification_fails() {
        let conn = Arc::new(state());
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let books = remember_independent_book(&conn);
        let mut port = Port {
            fail_verify_at: Some(2),
            ..Port::default()
        };
        assert!(matches!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                10,
            ),
            Err(TransitionError::Platform { step: "verify", .. })
        ));
        assert!(port.held);
        assert!(books.book_of("unix:uid:1001").is_some());
    }

    #[test]
    fn managed_book_cache_invalidates_during_committed_recovery() {
        let conn = Arc::new(state());
        let books = remember_independent_book(&conn);
        let mut port = Port {
            books_at_release: Some(books),
            ..Port::default()
        };
        {
            let conn = crate::state_lock::lock_state(&conn);
            let previous = ManagedPolicyRepository::new(&conn).get().expect("current");
            let proposed = policy();
            let manifest = port
                .capture_manifest(&previous, &proposed)
                .expect("manifest");
            let journal = ManagedPolicyTransitionRepository::new(&conn);
            let BeginManagedPolicyTransition::Prepared(attempt) = journal
                .prepare_bound(
                    &UserPrincipal::from_linux_uid(0),
                    &previous,
                    &proposed,
                    &manifest,
                    [7; 32],
                    10,
                )
                .expect("prepare")
            else {
                panic!("expected a prepared transition");
            };
            assert!(journal.mark_guarded(attempt.id, 10).expect("guard"));
            assert!(journal.begin_apply(attempt.id, 10).expect("apply"));
            assert!(journal.mark_verified(attempt.id, 10).expect("verify"));
            assert!(journal.commit(attempt.id, 10).expect("commit"));
        }
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).recover(20),
            Ok(TransitionOutcome::Recovered)
        );
    }

    #[test]
    fn an_unverified_owner_cannot_begin_a_transition() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port::default();
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &ManagedPolicyConfiguration::new(true, Some(UserPrincipal::from_linux_uid(1002)))
                .expect("owner"),
            10,
        );
        assert!(matches!(result, Err(TransitionError::Precondition(_))));
        assert_eq!(port.capture_count, 0);
        assert!(port.events.is_empty());
        assert_eq!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::Stable(before)
        );
    }

    #[test]
    fn an_owner_removed_during_apply_keeps_the_guard_and_journal() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_owner_at: Some(3),
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(result, Err(TransitionError::Precondition(_))));
        assert!(port.held);
        assert!(!port.events.contains(&"release"));
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::RestorePrevious(_)
        ));
    }

    #[test]
    fn a_journal_changed_during_final_verification_never_releases_the_guard() {
        let conn = std::sync::Arc::new(state());
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            finish_during_final_verify: Some(std::sync::Arc::clone(&conn)),
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert_eq!(result, Err(TransitionError::JournalChanged));
        assert!(port.held);
        assert!(!port.events.contains(&"release"));
    }

    #[test]
    fn unchanged_policy_does_not_require_platform_capture() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_capture: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            before.configuration(),
            10,
        );
        assert_eq!(result, Ok(TransitionOutcome::Unchanged));
        assert!(port.events.is_empty());
    }

    #[test]
    fn a_changed_manifest_is_rejected_before_journaling_or_holding() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            drift_on_second_capture: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(result, Err(TransitionError::Precondition(_))));
        assert!(port.events.is_empty());
        assert_eq!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::Stable(before)
        );
    }

    #[test]
    fn unchanged_policy_still_requires_a_valid_administrator_and_time() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_capture: true,
            ..Port::default()
        };
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::baseline(),
                &before,
                before.configuration(),
                10,
            ),
            Err(TransitionError::Unauthorized)
        );
        assert!(matches!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                before.configuration(),
                -1,
            ),
            Err(TransitionError::Precondition(_))
        ));
    }

    #[test]
    fn stale_policy_does_not_require_platform_capture() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        {
            let guard = crate::state_lock::lock_state(&conn);
            assert!(ManagedPolicyRepository::new(&guard)
                .compare_and_set(&before, &policy(), 1)
                .expect("publish fixture"));
        }
        let mut port = Port {
            fail_capture: true,
            ..Port::default()
        };
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                10,
            ),
            Ok(TransitionOutcome::StalePolicy)
        );
        assert!(port.events.is_empty());
    }

    #[test]
    fn pending_transition_is_busy_even_when_platform_capture_is_unavailable() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_hold: true,
            ..Port::default()
        };
        let _ = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        port.fail_capture = true;
        port.events.clear();
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                20,
            ),
            Ok(TransitionOutcome::Busy)
        );
        assert!(port.events.is_empty());
    }

    #[test]
    fn managed_policy_restart_needs_current_os_evidence_before_resuming_shared_dns() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut writer = Port::default();
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut writer).change(
                &UserPrincipal::from_linux_uid(0),
                &before,
                &policy(),
                10
            ),
            Ok(TransitionOutcome::Applied)
        );
        let users = || Some(vec![native_principal(1001).as_stored().to_owned()]);
        let dns = ManagedDnsAuthority::default();
        for mut port in [
            Port::default(),
            Port {
                restart_attested: true,
                fail_owner_at: Some(2),
                ..Port::default()
            },
            Port {
                restart_attested: true,
                drift_on_second_capture: true,
                ..Port::default()
            },
            Port {
                restart_attested: true,
                drift_guard_context_at: Some(2),
                ..Port::default()
            },
            Port {
                restart_attested: true,
                capture_host: true,
                ..Port::default()
            },
            Port {
                restart_attested: true,
                ..Port::default()
            },
        ] {
            let ready = port.restart_attested
                && port.fail_owner_at.is_none()
                && !port.drift_on_second_capture
                && port.drift_guard_context_at.is_none()
                && !port.capture_host;
            let result = ManagedTransitionCoordinator::new(&conn, &mut port)
                .with_dns(dns.clone())
                .recover(20);
            if ready {
                assert_eq!(result, Ok(TransitionOutcome::Recovered));
                assert!(matches!(dns.scope(users), ManagedDnsScope::Shared(_)));
            } else {
                assert!(result.is_err());
                assert!(matches!(dns.scope(users), ManagedDnsScope::Unavailable));
            }
            assert!(port.applied.is_empty());
            assert!(!port.held);
        }
    }

    #[test]
    fn managed_restart_readback_failure_keeps_ordinary_enforcement_frozen() {
        use crate::activation_coordinator::{
            ActivationCoordinator, ApplyFailurePolicy, CounterIds, FixedClock, InMemoryMarkerStore,
            NoopActivationAudit, ScriptedDispatcher,
        };
        use crate::active_sid_registry::ActiveSidRegistry;
        use crate::enforcement_write_gate::{EnforcementWriteGate, WriteAdmissionError};
        use crate::ipc::IpcRequestContext;
        use crate::routing_pause::{
            NoopRoutingPauseAudit, RoutingPauseCoordinator, ScriptedPauseDispatcher,
        };
        use nrr_shared::ipc::IpcClientProfile;
        use std::time::Duration;

        let conn = Arc::new(state());
        let owner = native_principal(1001);
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("initial mode");
        let config = policy();
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut Port::default())
                .change(&owner, &before, &config, 10),
            Ok(TransitionOutcome::Applied)
        );

        let registry = Arc::new(ActiveSidRegistry::new());
        let clock = FixedClock::new(1_700_000_000);
        let gate = Arc::new(EnforcementWriteGate::default());
        let pause = RoutingPauseCoordinator::new(
            Arc::clone(&conn),
            Arc::clone(&registry),
            Arc::new(ScriptedPauseDispatcher::new()),
            Arc::new(NoopRoutingPauseAudit),
            clock.clone(),
        );
        let activation = ActivationCoordinator::new(
            Arc::clone(&conn),
            registry,
            Arc::new(ScriptedDispatcher::new()),
            Arc::new(InMemoryMarkerStore::new()),
            Arc::new(NoopActivationAudit),
            clock,
            Arc::new(CounterIds::new()),
            ApplyFailurePolicy::AllOrNothing,
        )
        .with_enforcement_write_gate(Arc::clone(&gate));

        let mut port = Port::default();
        assert!(matches!(
            activation.recover_managed_policy(&pause, &mut port, 20),
            Err(TransitionError::Platform {
                step: "verify restart",
                ..
            })
        ));
        assert!(matches!(
            gate.ordinary_within(Duration::ZERO),
            Err(WriteAdmissionError::RecoveryRequired)
        ));

        let caller = IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: true,
            caller_principal: Some(owner),
            caller_pid: None,
        };
        let current = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("stored selection");
        assert_eq!(
            activation.change_managed_policy(&caller, &current, &config, &pause, &mut port, 21),
            Ok(TransitionOutcome::Unchanged)
        );
        assert!(matches!(
            gate.ordinary_within(Duration::ZERO),
            Err(WriteAdmissionError::RecoveryRequired)
        ));

        port.restart_attested = true;
        assert_eq!(
            activation.recover_managed_policy(&pause, &mut port, 22),
            Ok(TransitionOutcome::Recovered)
        );
        assert!(gate.ordinary_within(Duration::ZERO).is_ok());
    }

    #[test]
    fn stable_enabled_policy_without_pinned_plan_must_not_report_recovered() {
        let conn = Arc::new(state());
        {
            let guard = crate::state_lock::lock_state(&conn);
            let repo = ManagedPolicyRepository::new(&guard);
            let before = repo.get().expect("current");
            assert!(repo
                .compare_and_set(&before, &policy(), 1)
                .expect("enable fixture"));
        }
        let mut port = Port::default();
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).recover(20);
        assert!(matches!(result, Err(TransitionError::Precondition(_))));
        assert!(port.events.is_empty());
    }

    #[test]
    fn plan_callbacks_cannot_use_preparation_as_authority_to_apply() {
        use ManagedPolicyTransitionPhase::{Applying, Committed};
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port::default();
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert_eq!(result, Ok(TransitionOutcome::Applied));
        assert_eq!(port.plan_phases, [Applying, Applying, Committed]);
    }

    #[test]
    fn change_publishes_only_after_verification_and_releases_last() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port::default();
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert_eq!(result, Ok(TransitionOutcome::Applied));
        assert_eq!(
            port.events,
            ["hold", "apply", "verify", "verify", "release"]
        );
        assert!(!port.held);
        let current = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("published");
        assert!(current.enabled());
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("state"),
            ManagedPolicyRecoveryState::Stable(_)
        ));
    }

    #[test]
    fn a_guard_lost_during_application_cannot_publish_the_new_policy() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            lose_hold_after_verify_at: Some(1),
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform {
                step: "verify hold",
                ..
            })
        ));
        assert_eq!(
            ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
                .get()
                .expect("current"),
            before
        );
        assert!(!port.events.contains(&"release"));
    }

    #[test]
    fn a_guard_lost_during_recovery_cannot_mark_restoration_complete() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_hold: true,
            ..Port::default()
        };
        let _ = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        port.fail_hold = false;
        port.lose_hold_after_verify_at = Some(1);
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).recover(20);
        assert!(matches!(
            result,
            Err(TransitionError::Platform {
                step: "verify hold",
                ..
            })
        ));
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("journal"),
            ManagedPolicyRecoveryState::RestorePrevious(record)
                if record.phase != ManagedPolicyTransitionPhase::Restored
        ));
        assert!(!port.events.contains(&"release"));
    }

    #[test]
    fn failed_verification_keeps_protection_and_recovery_restores_previous() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_verify: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform { step: "verify", .. })
        ));
        assert!(port.held);
        assert_eq!(port.events, ["hold", "apply", "verify"]);
        assert_eq!(
            ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
                .get()
                .expect("current"),
            before
        );
        port.fail_verify = false;
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).recover(20);
        assert_eq!(result, Ok(TransitionOutcome::Recovered));
        assert_eq!(
            port.events,
            ["hold", "apply", "verify", "hold", "apply", "verify", "verify", "release"]
        );
        use ManagedPolicyTransitionPhase::{Applying, Restored};
        assert_eq!(
            port.plan_phases,
            [Applying, Applying, Applying, Applying, Restored]
        );
        assert!(!port.held);
        assert_eq!(
            ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
                .get()
                .expect("restored"),
            before
        );
    }

    #[test]
    fn recovery_rechecks_live_protection_after_recording_restoration() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_hold: true,
            ..Port::default()
        };
        let _ = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        port.fail_hold = false;
        port.fail_verify_at = Some(2);
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).recover(20);
        assert!(matches!(
            result,
            Err(TransitionError::Platform { step: "verify", .. })
        ));
        assert!(port.held);
        assert!(!port.events.contains(&"release"));
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("state"),
            ManagedPolicyRecoveryState::RestorePrevious(record)
                if record.phase == ManagedPolicyTransitionPhase::Restored
        ));
    }

    #[test]
    fn recovery_never_replays_a_transition_without_a_pinned_manifest() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_hold: true,
            ..Port::default()
        };
        let _ = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        // Simulate a pending record created by a pre-manifest build.
        crate::state_lock::lock_state(&conn)
            .execute(
                "UPDATE managed_policy_transition SET manifest = NULL, manifest_hash = NULL, guard_binding = NULL, guard_context = NULL",
                [],
            )
            .expect("legacy journal");
        port.fail_hold = false;
        port.events.clear();
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).recover(20);
        assert!(matches!(result, Err(TransitionError::Precondition(_))));
        assert!(port.events.is_empty());
    }

    #[test]
    fn failure_after_publication_reconciles_the_committed_policy() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_verify_at: Some(2),
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform { step: "verify", .. })
        ));
        assert!(port.held);
        assert!(!port.events.contains(&"release"));
        let committed = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("committed");
        assert!(committed.enabled());
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).recover(20),
            Ok(TransitionOutcome::Recovered)
        );
        assert_eq!(port.applied.last(), Some(&committed));
        assert!(!port.held);
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn)).recovery_state().expect("state"),
            ManagedPolicyRecoveryState::Stable(snapshot) if snapshot == committed
        ));
    }

    #[test]
    fn failed_hold_never_applies_or_publishes_the_proposal() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_hold: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform { step: "hold", .. })
        ));
        assert_eq!(port.events, ["hold"]);
        assert_eq!(
            ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
                .get()
                .expect("current"),
            before
        );
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("state"),
            ManagedPolicyRecoveryState::RestorePrevious(_)
        ));
    }

    #[test]
    fn failed_release_keeps_committed_attempt_recoverable() {
        let conn = state();
        let before = ManagedPolicyRepository::new(&crate::state_lock::lock_state(&conn))
            .get()
            .expect("current");
        let mut port = Port {
            fail_release: true,
            ..Port::default()
        };
        let result = ManagedTransitionCoordinator::new(&conn, &mut port).change(
            &UserPrincipal::from_linux_uid(0),
            &before,
            &policy(),
            10,
        );
        assert!(matches!(
            result,
            Err(TransitionError::Platform {
                step: "release",
                ..
            })
        ));
        assert!(port.held);
        assert!(matches!(
            ManagedPolicyTransitionRepository::new(&crate::state_lock::lock_state(&conn))
                .recovery_state()
                .expect("state"),
            ManagedPolicyRecoveryState::ReconcileCommitted(_)
        ));
        port.fail_release = false;
        assert_eq!(
            ManagedTransitionCoordinator::new(&conn, &mut port).recover(20),
            Ok(TransitionOutcome::Recovered)
        );
        assert!(!port.held);
    }
}
