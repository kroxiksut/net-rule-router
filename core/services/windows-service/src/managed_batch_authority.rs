//! Journal and binding checks for the native WFP batch. The caller must hold
//! the service transition lock and supply independent live OS observations.
//! This adapter does not by itself attest packet enforcement or enable IPC.

use std::sync::Mutex;

use nrr_platform_windows::win32_ffi::wfp_filter::transition_guard_v1::{
    BoundBatch, BoundBatchInstallAuthority, BoundBatchPolicyAuthority, BoundBatchReleaseAuthority,
    BoundScope,
};
use nrr_platform_windows::PlatformError;
use nrr_service_runtime::managed_guard_scope::{compile_manifest, GuardDestination};
use nrr_service_runtime::managed_policy_transition::ManagedReleaseAuthorization;
use nrr_storage::managed_policy_transition::{
    ManagedPolicyRecoveryState, ManagedPolicyTransition, ManagedPolicyTransitionPhase,
    ManagedPolicyTransitionRepository,
};
use rusqlite::Connection;

mod static_policy;
pub(crate) use static_policy::{
    startup_pending_readback_filters, startup_stable_blocks, startup_stable_static_filters,
    startup_static_filters,
};
pub use static_policy::{StaticPolicyExecution, StaticPolicyObservations};

fn refused(detail: impl Into<String>) -> PlatformError {
    PlatformError::Transient {
        operation: "managed WFP batch authority",
        detail: detail.into(),
    }
}

/// Preflight the native batch limits before preparing a durable transition.
/// A separate path is required for an empty scope or a larger batch.
pub fn validate_native_scope(scope: &[GuardDestination]) -> Result<(), String> {
    BoundBatch::validate_scope(
        scope
            .iter()
            .map(|entry| (entry.principal.as_stored(), entry.destination)),
    )
    .map_err(|error| error.to_string())
}

fn same_live_attempt(pinned: &ManagedPolicyTransition, current: &ManagedPolicyTransition) -> bool {
    use ManagedPolicyTransitionPhase::*;
    let advances = match pinned.phase {
        Prepared => true,
        Guarded => matches!(
            current.phase,
            Guarded | Applying | Verified | Committed | Restored
        ),
        Applying => matches!(current.phase, Applying | Verified | Committed | Restored),
        Verified => matches!(current.phase, Verified | Committed | Restored),
        Committed => current.phase == Committed,
        Restored => current.phase == Restored,
    };
    if !advances || current.updated_at_ms < pinned.updated_at_ms {
        return false;
    }
    let mut identity = current.clone();
    identity.phase = pinned.phase;
    identity.updated_at_ms = pinned.updated_at_ms;
    identity == *pinned
}

/// Observers must freshly attest the platform context and both phase bindings
/// for each destination. They must not derive those facts from the batch.
pub struct BatchEvidence<'a, C, L> {
    journal: &'a Mutex<Connection>,
    attempt: &'a ManagedPolicyTransition,
    scope: &'a [GuardDestination],
    context: C,
    interfaces: L,
}

impl<'a, C, L> BatchEvidence<'a, C, L>
where
    C: FnMut() -> Result<[u8; 32], String>,
    L: FnMut(&GuardDestination) -> Result<(u64, u64), String>,
{
    pub fn new(
        journal: &'a Mutex<Connection>,
        attempt: &'a ManagedPolicyTransition,
        scope: &'a [GuardDestination],
        context: C,
        interfaces: L,
    ) -> Self {
        Self {
            journal,
            attempt,
            scope,
            context,
            interfaces,
        }
    }

    fn expected_batch(&mut self) -> Result<BoundBatch, PlatformError> {
        validate_native_scope(self.scope).map_err(refused)?;
        let binding = self
            .attempt
            .require_guard_binding()
            .map_err(|e| refused(e.to_string()))?;
        let pinned_context = binding
            .require_platform_context()
            .map_err(|e| refused(e.to_string()))?;
        if (self.context)().map_err(refused)? != *pinned_context {
            return Err(refused("managed guard context changed"));
        }
        let manifest = self
            .attempt
            .manifest
            .as_ref()
            .ok_or_else(|| refused("missing manifest"))?;
        let pinned_scope = compile_manifest(manifest).map_err(refused)?;
        if pinned_scope != self.scope {
            return Err(refused("managed guard scope differs from journal"));
        }
        let mut interfaces = Vec::with_capacity(self.scope.len());
        for destination in self.scope {
            let (old, new) = (self.interfaces)(destination).map_err(refused)?;
            interfaces.push((destination, old, new));
        }
        // Interface discovery may outlive the context observed above.
        if (self.context)().map_err(refused)? != *pinned_context {
            return Err(refused(
                "managed guard context changed during interface discovery",
            ));
        }
        let scopes = interfaces
            .iter()
            .map(|(destination, old, new)| BoundScope {
                sid: destination.principal.as_stored(),
                destination: destination.destination,
                old_luid: Some(*old),
                new_luid: Some(*new),
            })
            .collect();
        let id = u64::try_from(self.attempt.id).map_err(|_| refused("invalid attempt id"))?;
        // Native marker version 1 is independent of the journal encoding version.
        BoundBatch::new(id, 1, *binding.nonce(), scopes)
    }

    fn check(&mut self, observed: &BoundBatch) -> Result<(), PlatformError> {
        self.check_phase(observed, false)
    }

    fn check_phase(
        &mut self,
        observed: &BoundBatch,
        allow_progress: bool,
    ) -> Result<(), PlatformError> {
        let expected = self.expected_batch()?;
        if !expected.same_binding(observed) {
            return Err(refused("native batch differs from the attested scope"));
        }
        // Read after the external observations, so a retired or replaced
        // attempt cannot authorize a native mutation.
        let conn = self
            .journal
            .lock()
            .map_err(|_| refused("managed journal lock unavailable"))?;
        let current = match ManagedPolicyTransitionRepository::new(&conn)
            .recovery_state()
            .map_err(|e| refused(e.to_string()))?
        {
            ManagedPolicyRecoveryState::ReconcileCommitted(record)
            | ManagedPolicyRecoveryState::RestorePrevious(record) => record,
            ManagedPolicyRecoveryState::Stable(_) => {
                return Err(refused("managed journal is no longer pending"))
            }
        };
        let matches = if allow_progress {
            same_live_attempt(self.attempt, &current)
        } else {
            current == *self.attempt
        };
        if !matches {
            return Err(refused("managed journal changed"));
        }
        Ok(())
    }

    /// Recheck the exact bound objects around a native read. A coordinator may
    /// retain the original prepared record while the same attempt advances.
    /// Matching visible configuration does not prove packet enforcement.
    pub fn verify_hold_configuration(&mut self, batch: &BoundBatch) -> Result<(), PlatformError> {
        self.check_phase(batch, true)?;
        if !batch
            .read_native_configuration_report()?
            .matches_visible_configuration()
        {
            return Err(refused("managed native hold configuration differs"));
        }
        self.check_phase(batch, true)
    }

    /// Reuse an exactly matching hold during recovery, or install an absent
    /// batch. The native installer refuses partial or conflicting objects.
    /// The caller must serialize transitions and independently prove enforcement.
    pub fn ensure_hold_configuration(&mut self) -> Result<(), PlatformError> {
        let batch = self.expected_batch()?;
        self.check(&batch)?;
        if !batch
            .read_native_configuration_report()?
            .matches_visible_configuration()
        {
            batch.install_native_hold(self)?;
        }
        self.verify_hold_configuration(&batch)
    }

    /// Read the native configuration for this attempt without changing it.
    pub fn verify_current_hold_configuration(&mut self) -> Result<(), PlatformError> {
        let batch = self.expected_batch()?;
        self.verify_hold_configuration(&batch)
    }

    fn verify_static_configuration(
        &mut self,
        batch: &BoundBatch,
        target: &[nrr_platform_api::types::WfpFilterSpec],
    ) -> Result<(), PlatformError> {
        self.check(batch)?;
        batch.verify_native_static_policy(target)?;
        self.check(batch)
    }
}

impl<C, L> BoundBatchInstallAuthority for BatchEvidence<'_, C, L>
where
    C: FnMut() -> Result<[u8; 32], String>,
    L: FnMut(&GuardDestination) -> Result<(u64, u64), String>,
{
    fn verify_install(&mut self, batch: &BoundBatch) -> Result<(), PlatformError> {
        self.check(batch)
    }
}

impl<C, L> BoundBatchPolicyAuthority for BatchEvidence<'_, C, L>
where
    C: FnMut() -> Result<[u8; 32], String>,
    L: FnMut(&GuardDestination) -> Result<(u64, u64), String>,
{
    fn verify_policy_change(&mut self, batch: &BoundBatch) -> Result<(), PlatformError> {
        self.check(batch)
    }
}

/// Replacement verification must inspect the live policy and ownership and
/// remain valid through commit under the caller's transition lock. The callback
/// must not enter WFP because it runs in the native write transaction.
pub struct ReleaseAuthority<'a, C, L, R> {
    evidence: BatchEvidence<'a, C, L>,
    authorization: &'a ManagedReleaseAuthorization<'a>,
    replacement: R,
}

impl<'a, C, L, R> ReleaseAuthority<'a, C, L, R> {
    pub fn new(
        evidence: BatchEvidence<'a, C, L>,
        authorization: &'a ManagedReleaseAuthorization<'a>,
        replacement: R,
    ) -> Self {
        Self {
            evidence,
            authorization,
            replacement,
        }
    }
}

impl<C, L, R> BoundBatchReleaseAuthority for ReleaseAuthority<'_, C, L, R>
where
    C: FnMut() -> Result<[u8; 32], String>,
    L: FnMut(&GuardDestination) -> Result<(u64, u64), String>,
    R: FnMut(&ManagedReleaseAuthorization<'_>) -> Result<(), String>,
{
    fn pinned_replacement(
        &mut self,
        batch: &BoundBatch,
    ) -> Result<Vec<nrr_platform_api::types::WfpFilterSpec>, PlatformError> {
        let attempt = self.authorization.attempt();
        if attempt != self.evidence.attempt {
            return Err(refused("release authorization belongs to another attempt"));
        }
        let target = match attempt.phase {
            ManagedPolicyTransitionPhase::Committed => &attempt.proposed,
            ManagedPolicyTransitionPhase::Restored => &attempt.previous,
            _ => return Err(refused("release attempt is not reconciled")),
        };
        if self.authorization.target() != target {
            return Err(refused("release target differs from the durable policy"));
        }
        self.evidence.check(batch)?;
        startup_static_filters(attempt).map_err(refused)
    }

    fn verify_release(&mut self, batch: &BoundBatch) -> Result<(), PlatformError> {
        if self.authorization.attempt() != self.evidence.attempt {
            return Err(refused("release authorization belongs to another attempt"));
        }
        self.evidence.check(batch)?;
        (self.replacement)(self.authorization).map_err(refused)?;
        self.evidence.check(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_domain::managed_policy::ManagedPolicyConfiguration;
    use nrr_domain::user_principal::UserPrincipal;
    use nrr_platform_api::enforcement::{
        managed_plan, AppScope, Coverage, DstMatch, EgressConstraint, EnforcementPlan, FlowMatch,
        FlowRule, Precedence, PrecedenceClass, PrincipalScope, Verdict,
    };
    use nrr_storage::managed_policy::ManagedPolicyRepository;
    use nrr_storage::managed_policy_transition::{
        BeginManagedPolicyTransition, ManagedTransitionManifest, ManagedTransitionSubject,
    };
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;
    use std::cell::Cell;

    #[test]
    fn retired_journal_or_changed_interface_cannot_authorize_the_native_batch() {
        let principal = UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1000").expect("SID");
        let address = "192.0.2.55".parse().expect("address");
        let previous = EnforcementPlan {
            principal: principal.clone(),
            flows: Vec::new(),
            routes: Vec::new(),
            policy_rules: Vec::new(),
        };
        let mut proposed = previous.clone();
        proposed.flows.push(FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::KillSwitchBlock,
                ordinal: 1,
            },
            flow: FlowMatch {
                dst: DstMatch::HostV4("192.0.2.55".parse().expect("IPv4")),
                dst_port: None,
                protocol: None,
            },
            principal: PrincipalScope::User(principal.clone()),
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::AllPackets,
            observed_by_program: false,
        });
        let manifest = ManagedTransitionManifest::new(
            "neutral-enforcement-v1".into(),
            vec![ManagedTransitionSubject {
                principal: principal.clone(),
                previous_plan: managed_plan::encode(&previous).expect("previous"),
                proposed_plan: managed_plan::encode(&proposed).expect("proposed"),
            }],
        )
        .expect("manifest");
        let runner =
            SqliteMigrationRunner::for_state_db(Connection::open_in_memory().expect("database"));
        runner.run_pending_migrations().expect("migrate");
        let conn = Mutex::new(runner.into_connection());
        let attempt = {
            let db = conn.lock().expect("lock");
            let before = ManagedPolicyRepository::new(&db).get().expect("policy");
            let next = ManagedPolicyConfiguration::new(true, Some(principal.clone()))
                .expect("configuration");
            match ManagedPolicyTransitionRepository::new(&db)
                .prepare_bound(&principal, &before, &next, &manifest, [7; 32], 10)
                .expect("prepare")
            {
                BeginManagedPolicyTransition::Prepared(record) => *record,
                _ => panic!("expected prepared attempt"),
            }
        };
        let scope = compile_manifest(&manifest).expect("scope");
        let batch = BoundBatch::new(
            u64::try_from(attempt.id).expect("id"),
            1,
            *attempt.require_guard_binding().expect("binding").nonce(),
            vec![BoundScope {
                sid: principal.as_stored(),
                destination: address,
                old_luid: Some(19),
                new_luid: Some(19),
            }],
        )
        .expect("batch");
        let luid = Cell::new(19);
        let mut evidence = BatchEvidence::new(
            &conn,
            &attempt,
            &scope,
            || Ok([7; 32]),
            |_| Ok((luid.get(), luid.get())),
        );
        assert!(evidence.verify_install(&batch).is_ok());
        // A platform change during interface discovery must not authorize an install.
        let context_changed = Cell::new(false);
        let mut changing_evidence = BatchEvidence::new(
            &conn,
            &attempt,
            &scope,
            || {
                Ok(if context_changed.get() {
                    [8; 32]
                } else {
                    [7; 32]
                })
            },
            |_| {
                context_changed.set(true);
                Ok((19, 19))
            },
        );
        assert!(changing_evidence.verify_install(&batch).is_err());
        {
            let db = conn.lock().expect("lock");
            assert!(ManagedPolicyTransitionRepository::new(&db)
                .mark_guarded(attempt.id, 11)
                .expect("advance journal"));
        }
        // The coordinator retains the prepared record while the journal
        // advances. Reads may follow that attempt, installations may not.
        assert!(evidence.check_phase(&batch, true).is_ok());
        assert!(evidence.verify_install(&batch).is_err());
        let current = {
            let db = conn.lock().expect("lock");
            match ManagedPolicyTransitionRepository::new(&db)
                .recovery_state()
                .expect("read journal")
            {
                ManagedPolicyRecoveryState::RestorePrevious(record) => record,
                _ => panic!("expected pending attempt"),
            }
        };
        let mut changed = current.clone();
        changed.id += 1;
        assert!(!same_live_attempt(&attempt, &changed));
        changed = current;
        changed.phase = ManagedPolicyTransitionPhase::Prepared;
        let mut later = attempt.clone();
        later.phase = ManagedPolicyTransitionPhase::Applying;
        assert!(!same_live_attempt(&later, &changed));
        luid.set(20);
        assert!(evidence.check_phase(&batch, true).is_err());
        luid.set(19);
        conn.lock()
            .expect("lock")
            .execute("DELETE FROM managed_policy_transition", [])
            .expect("retire");
        assert!(evidence.verify_install(&batch).is_err());
    }
}
