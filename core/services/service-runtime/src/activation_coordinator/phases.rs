//! The three phases of one activation.
//!
//! Phase 1 consumes the confirmation token and marks the attempt; phase 2
//! applies to every target SID; phase 3 either commits (`3a`) or reverts and
//! rejects (`3b`, with a separate entry for a pre-flight that never got to
//! apply). Splitting them out of the coordinator's impl is what makes the
//! sequence readable as a sequence — inline they were four hundred lines
//! between the token helpers and the integrity scan.
//!
//! Same inherent impl, split across files. Behaviour is unchanged.

use super::*;

// Carried over from the impl this was split out of — the same code under
// the same exemption, not a new one.
#[allow(clippy::unwrap_used, clippy::expect_used)]
impl ActivationCoordinator {
    // `pub(super)` because the impl is split across files and the parent is
    // now the caller.
    pub(super) fn phase1_consume_and_mark(
        &self,
        principal: &str,
        revision_id: &RevisionId,
        token: &ConfirmationToken,
        correlation_id: &str,
        now: i64,
    ) -> Result<Phase1Outcome, PolicyError> {
        let conn = lock_state(&self.conn);
        let configuration =
            crate::managed_policy_authority::load_for_write(&conn).map_err(|message| {
                PolicyError::StorageFailure {
                    operation: "managed_policy.get",
                    message,
                }
            })?;
        let previous_managed_rules = if configuration.enabled() {
            crate::production_rules_provider::book_in_force_for(&conn, principal)
                .map_err(|message| PolicyError::StorageFailure {
                    operation: "managed_policy.previous_book",
                    message,
                })?
                .map(|book| book.rules_json)
        } else {
            None
        };
        let token_store = MutationTokenStoreSqlite::new(&conn);
        // Consume scoped to the principal AND to this revision: a token is
        // issued to activate ONE candidate and its payload says which, so both
        // conditions are stated to the store rather than checked afterwards. A
        // token of the right user for a different candidate now fails without
        // being burned — it still authorises what the user actually confirmed.
        let outcome = token_store
            .consume_for_matching(principal, token.as_str(), now, |payload| {
                Self::token_revision_of(payload).as_deref() == Some(revision_id.as_str())
            })
            .map_err(|e| PolicyError::StorageFailure {
                operation: "consume_token",
                message: e.to_string(),
            })?;
        match outcome {
            ConsumeOutcome::Consumed { .. } => {}
            ConsumeOutcome::PayloadRejected => {
                return Err(PolicyError::ConfirmationTokenForOtherRevision)
            }
            ConsumeOutcome::Unknown => return Err(PolicyError::ConfirmationTokenUnknown),
            ConsumeOutcome::AlreadyConsumed => {
                return Err(PolicyError::ConfirmationTokenAlreadyUsed)
            }
            ConsumeOutcome::Expired => return Err(PolicyError::ConfirmationTokenExpired),
        }

        // The previous active revision to supersede is THIS principal's.
        let previous_revision = self.revisions_repo(&conn).get_active_for(principal);
        // Audit never runs under the state lock: a panic there poisons it.
        drop(conn);
        self.audit.emit(ActivationAuditEvent::TokenConsumed {
            principal: principal.to_string(),
            revision_id: revision_id.as_str().to_string(),
            token: token.as_str().to_string(),
        });
        let previous_revision = previous_revision.map_err(|e| PolicyError::StorageFailure {
            operation: "get_active",
            message: e.to_string(),
        })?;

        let sids = self.apply_target_sids(configuration.configuration(), principal);
        if configuration.enabled() && !sids.is_empty() && previous_managed_rules.is_none() {
            return Err(PolicyError::StorageFailure {
                operation: "managed_policy.previous_book",
                message:
                    "the revision cannot be rolled back to any effective book for its subjects"
                        .into(),
            });
        }
        let attempt_id = self.ids.new_attempt_id();
        let marker = ApplyAttemptMarker {
            attempt_id: attempt_id.clone(),
            active_revision_id: revision_id.as_str().to_string(),
            phase: ApplyPhase::Applying,
            started_at_epoch_secs: now as u64,
            last_step_at_epoch_secs: now as u64,
            intended_rollback_to: previous_revision.as_ref().map(|r| r.revision_id.clone()),
            correlation_id: correlation_id.to_string(),
        };
        self.marker_store
            .write(&marker)
            .map_err(PolicyError::MarkerWriteFailed)?;

        Ok(Phase1Outcome {
            attempt_id,
            sids,
            previous_revision,
            configuration: configuration.configuration().clone(),
            previous_managed_rules,
        })
    }

    // `pub(super)` because the impl is split across files and the parent is
    // now the caller.
    pub(super) fn run_pre_flight(
        &self,
        configuration: &ManagedPolicyConfiguration,
        principal: &str,
        sids: &[String],
        rules_json: &str,
    ) -> PreFlightOutcome {
        let registered_now: std::collections::HashSet<String> = self
            .apply_target_sids(configuration, principal)
            .into_iter()
            .collect();
        let mut warnings: Vec<PreFlightWarning> = Vec::new();
        let mut failures: Vec<(String, String)> = Vec::new();
        for sid in sids {
            if !registered_now.contains(sid) {
                failures.push((
                    sid.clone(),
                    "SID left ActiveSidRegistry between Phase 1 and pre-flight".into(),
                ));
                continue;
            }
            match self.dispatcher.pre_flight_for_sid(sid, rules_json) {
                Ok(per_sid) => {
                    for w in per_sid {
                        if w.category.blocks_activation() {
                            failures.push((w.sid.clone(), w.message.clone()));
                        }
                        warnings.push(w);
                    }
                }
                Err(failure) => failures.push((failure.sid, failure.message)),
            }
        }
        PreFlightOutcome { warnings, failures }
    }

    /// The subset of `sids` the baseline may still be written to. Non-baseline
    /// principals own their own revision, so the set is returned unchanged.
    // `pub(super)` because the impl is split across files and the parent is
    // now the caller.
    pub(super) fn still_inheriting(
        &self,
        configuration: &ManagedPolicyConfiguration,
        principal: &str,
        sids: &[String],
    ) -> Vec<String> {
        if let Some(owner) = configuration.effective_owner() {
            let applies = principal == owner.as_stored()
                || (principal == nrr_storage::BASELINE_PRINCIPAL
                    && self.inherits_baseline(owner.as_stored()));
            return if applies { sids.to_vec() } else { Vec::new() };
        }
        if principal != nrr_storage::BASELINE_PRINCIPAL {
            return sids.to_vec();
        }
        let kept: Vec<String> = sids
            .iter()
            .filter(|sid| matches!(self.current_active_for(sid), Ok(None)))
            .cloned()
            .collect();
        if kept.len() != sids.len() {
            tracing::info!(
                target: "nrr::activation",
                msg_key = "activation-baseline-inheritance-dropped",
                dropped = (sids.len() - kept.len()) as u64,
                "a user stopped inheriting the baseline between phases — their own revision stands",
            );
        }
        kept
    }

    // `pub(super)` because the impl is split across files and the parent is
    // now the caller.
    pub(super) fn phase2_apply(
        &self,
        attempt_id: &str,
        revision_owner: &str,
        revision_id: &RevisionId,
        sids: &[String],
        rules_json: &str,
    ) -> Phase2Outcome {
        let mut succeeded: Vec<String> = Vec::with_capacity(sids.len());
        let mut failed: Vec<(String, String)> = Vec::new();
        let mut observations = Vec::new();
        for sid in sids {
            let context = ApplyDispatchContext {
                attempt_id: attempt_id.to_owned(),
                revision_owner: revision_owner.to_owned(),
                revision_id: revision_id.clone(),
                target_sid: sid.clone(),
            };
            let ObservedApplyDispatch { result, receipt } =
                self.dispatcher.apply_for_sid_observed(&context, rules_json);
            if !matches!(receipt, ApplyDispatchReceipt::Unreported) {
                observations.push(Phase2DispatchObservation {
                    context,
                    receipt,
                    dispatch_ok: result.is_ok(),
                });
            }
            match result {
                Ok(()) => succeeded.push(sid.clone()),
                Err(failure) => failed.push((failure.sid, failure.message)),
            }
        }
        Phase2Outcome {
            succeeded,
            failed,
            observations,
        }
    }

    /// Project receipts after commit or revert so they cannot decide either.
    pub(super) fn record_dispatch_observations(&self, observations: &[Phase2DispatchObservation]) {
        for observation in observations {
            let receipt = observation.receipt.for_context(&observation.context);
            self.audit
                .dispatch_observed(&observation.context, receipt, observation.dispatch_ok);
        }
    }

    // `pub(super)` because the impl is split across files and the parent is
    // now the caller.
    pub(super) fn phase3a_success(
        &self,
        principal: &str,
        revision_id: &RevisionId,
        phase1: &Phase1Outcome,
        drift: Vec<(String, String)>,
        now: i64,
    ) -> Result<ActivationOutcome, PolicyError> {
        // Activating a TAMPERED revision is refused outright. The row being
        // superseded may well be tampered - that is what the integrity gate
        // rolls us out of - so it does not stop the activation; the transition
        // leaves its signature failing for whoever looks next.
        {
            let conn = lock_state(&self.conn);
            let verdict = self
                .revisions_repo(&conn)
                .verify_row_hmac(revision_id.as_str())
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "verify_row_hmac",
                    message: e.to_string(),
                })?;
            if matches!(
                verdict,
                Some(nrr_storage::revision_hmac::HmacVerification::Tampered)
            ) {
                return Err(PolicyError::StorageFailure {
                    operation: "verify_row_hmac",
                    message: format!(
                        "revision {} failed integrity check; refusing to activate it",
                        revision_id.as_str()
                    ),
                });
            }
        }
        // The status change (which re-signs what it rewrites) and the pointer
        // are ONE commit. Apart, a crash between them leaves a revision marked active that the
        // pointer does not name, or rows whose signatures no longer match their
        // contents - which the integrity gate reads as tampering and answers by
        // discarding the user's rules. The marker file is cleared after the
        // commit: a marker left behind describes an attempt that did finish,
        // which recovery can see and settle, whereas a half-written database
        // cannot be reasoned about at all.
        self.anchored(&crate::rules_anchor::AnchorScope::one(principal), || {
            let conn = lock_state(&self.conn);
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "begin_activation_tx",
                    message: e.to_string(),
                })?;
            let repo = self.revisions_repo(&conn);
            repo.mark_apply_succeeded_for(
                principal,
                revision_id.as_str(),
                phase1
                    .previous_revision
                    .as_ref()
                    .map(|r| r.revision_id.as_str()),
                now,
            )
            .map_err(|e| PolicyError::StorageFailure {
                operation: "mark_apply_succeeded",
                message: e.to_string(),
            })?;
            repo.set_active_pointer_for(
                principal,
                &ActiveRevisionPointer {
                    revision_id: revision_id.as_str().to_string(),
                    activated_at: now,
                    apply_attempt_id: Some(phase1.attempt_id.clone()),
                },
            )
            .map_err(|e| PolicyError::StorageFailure {
                operation: "set_active_pointer",
                message: e.to_string(),
            })?;
            tx.commit().map_err(|e| PolicyError::StorageFailure {
                operation: "commit_activation_tx",
                message: e.to_string(),
            })
        })?;
        // Past the commit an error would tell the caller "not applied" about
        // rules that are active, and send it to revert them. A marker left
        // behind names an attempt that did finish; boot recovery settles it.
        if let Err(e) = self.marker_store.clear() {
            tracing::warn!(
                target: "nrr::activation",
                revision_id = %revision_id,
                "activation committed but its apply marker could not be cleared: {e}",
            );
        }

        let succeeded_sids: Vec<String> = phase1
            .sids
            .iter()
            .filter(|s| !drift.iter().any(|(d, _)| d == *s))
            .cloned()
            .collect();
        let pre_flight_passed_but_apply_failed =
            self.failure_policy() == ApplyFailurePolicy::BestEffort && !drift.is_empty();
        if pre_flight_passed_but_apply_failed {
            self.audit
                .emit(ActivationAuditEvent::PreFlightPassedButApplyFailed {
                    principal: principal.to_string(),
                    revision_id: revision_id.as_str().to_string(),
                    sid_failures: drift.clone(),
                });
        }
        self.audit.emit(ActivationAuditEvent::RevisionActivated {
            principal: principal.to_string(),
            revision_id: revision_id.as_str().to_string(),
            previous_revision_id: phase1
                .previous_revision
                .as_ref()
                .map(|r| r.revision_id.clone()),
            succeeded_sids: succeeded_sids.clone(),
            drift_sids: drift.clone(),
        });
        if drift.is_empty() {
            Ok(ActivationOutcome::Activated {
                revision_id: revision_id.clone(),
                applied_at_secs: now,
            })
        } else {
            Ok(ActivationOutcome::AppliedWithDrift {
                revision_id: revision_id.clone(),
                succeeded_sids,
                failed_sids: drift,
            })
        }
    }

    // `principal` as the first param pushes this internal phase helper to
    // 8 args. Bundling them into a struct would obscure the linear phase
    // flow for no real benefit on a private fn.
    #[allow(clippy::too_many_arguments)]
    // `pub(super)` because the impl is split across files and the parent is
    // now the caller.
    pub(super) fn phase3b_revert_and_reject(
        &self,
        principal: &str,
        revision_id: &RevisionId,
        phase1: &Phase1Outcome,
        target_rules_json: &str,
        phase2: Phase2Outcome,
        pre_flight_passed: bool,
        now: i64,
    ) -> Result<ActivationOutcome, PolicyError> {
        let _ = target_rules_json; // explicitly unused — caller passes it for symmetry
        let (reverted, revert_failures) =
            self.revert_to_previous(revision_id, phase1, &phase2.touched());

        let mut reason = format!(
            "{} SID(s) failed Phase 2: {}",
            phase2.failed.len(),
            phase2
                .failed
                .iter()
                .map(|(s, m)| format!("{s}={m}"))
                .collect::<Vec<_>>()
                .join("; ")
        );
        // Recorded on the revision itself: whoever reads why it was rejected
        // also needs to know the machine was not fully put back.
        push_revert_failures(&mut reason, &revert_failures);
        {
            let conn = lock_state(&self.conn);
            let repo = self.revisions_repo(&conn);
            repo.mark_apply_failed_for(principal, revision_id.as_str(), &reason, now)
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "mark_apply_failed",
                    message: e.to_string(),
                })?;
        }
        self.marker_store
            .clear()
            .map_err(PolicyError::MarkerWriteFailed)?;

        if pre_flight_passed {
            self.audit
                .emit(ActivationAuditEvent::PreFlightPassedButApplyFailed {
                    principal: principal.to_string(),
                    revision_id: revision_id.as_str().to_string(),
                    sid_failures: phase2.failed.clone(),
                });
        }
        self.audit.emit(ActivationAuditEvent::RevisionRejected {
            principal: principal.to_string(),
            revision_id: revision_id.as_str().to_string(),
            reason: reason.clone(),
            sid_failures: phase2.failed.clone(),
        });
        Ok(ActivationOutcome::RolledBackOnFailure {
            rejected_revision: revision_id.clone(),
            reverted_sids: reverted,
            reason,
        })
    }

    /// Phase 3a could not commit: the pointer never moved, yet phase 2 has
    /// already put the new rules into the kernel. Revert what it touched,
    /// close the attempt so nothing reads it as still in flight, and fail
    /// loudly. The confirmation token stays consumed — a retry goes through a
    /// fresh review, never through a token that already authorised once.
    pub(super) fn phase3a_unrecorded(
        &self,
        principal: &str,
        revision_id: &RevisionId,
        phase1: &Phase1Outcome,
        touched: &[String],
        error: PolicyError,
        now: i64,
    ) -> Result<ActivationOutcome, PolicyError> {
        tracing::error!(
            target: "nrr::activation",
            msg_key = "activation-commit-failed",
            revision_id = %revision_id,
            error = %error,
            "the activation could not be recorded; reverting the rules it applied",
        );
        let (_reverted, revert_failures) = self.revert_to_previous(revision_id, phase1, touched);
        let mut reason = format!("activation could not be recorded: {error}");
        push_revert_failures(&mut reason, &revert_failures);
        // Best-effort: the store may be what failed. A row left a candidate
        // can still only be activated with a newly issued token.
        {
            let conn = lock_state(&self.conn);
            if let Err(e) = self.revisions_repo(&conn).mark_apply_failed_for(
                principal,
                revision_id.as_str(),
                &reason,
                now,
            ) {
                tracing::warn!(
                    target: "nrr::activation",
                    revision_id = %revision_id,
                    "could not mark the unrecorded activation rejected; it stays a candidate: {e}",
                );
            }
        }
        if let Err(e) = self.marker_store.clear() {
            tracing::warn!(
                target: "nrr::activation",
                revision_id = %revision_id,
                "could not clear the apply marker of an unrecorded activation; boot recovery will: {e}",
            );
        }
        self.audit.emit(ActivationAuditEvent::RevisionRejected {
            principal: principal.to_string(),
            revision_id: revision_id.as_str().to_string(),
            reason: reason.clone(),
            sid_failures: revert_failures,
        });
        Err(PolicyError::ActivationNotRecorded {
            revision_id: revision_id.clone(),
            detail: reason,
        })
    }

    /// Put `sids` back on the previous revision's rules (none if there was
    /// none). Returns the SIDs reverted and the ones whose revert failed.
    fn revert_to_previous(
        &self,
        revision_id: &RevisionId,
        phase1: &Phase1Outcome,
        sids: &[String],
    ) -> (Vec<String>, Vec<(String, String)>) {
        let previous_rules_json = phase1
            .previous_managed_rules
            .clone()
            .or_else(|| {
                phase1
                    .previous_revision
                    .as_ref()
                    .map(|r| r.rules_json.clone())
            })
            .unwrap_or_else(|| "{}".to_string());
        let mut reverted: Vec<String> = Vec::new();
        let mut failures: Vec<(String, String)> = Vec::new();
        for sid in sids {
            match self.dispatcher.revert_for_sid(sid, &previous_rules_json) {
                Ok(()) => reverted.push(sid.clone()),
                // The SID keeps rules from a revision that is not in force,
                // and nothing else would say so.
                Err(failure) => {
                    tracing::error!(
                        target: "nrr::activation",
                        msg_key = "activation-revert-failed",
                        sid = %failure.sid,
                        revision_id = %revision_id,
                        error = %failure.message,
                        "revert after a failed activation did not succeed; this SID may still be enforcing rules from a rejected revision",
                    );
                    failures.push((failure.sid, failure.message));
                }
            }
        }
        (reverted, failures)
    }

    // `pub(super)` because the impl is split across files and the parent is
    // now the caller.
    pub(super) fn phase3b_pre_flight_failed(
        &self,
        principal: &str,
        revision_id: &RevisionId,
        phase1: &Phase1Outcome,
        sid_failures: Vec<(String, String)>,
        now: i64,
    ) -> Result<ActivationOutcome, PolicyError> {
        let _ = phase1; // marker has already been written; no SID work to undo
        let reason = format!("pre-flight rejected {} SID(s)", sid_failures.len());
        {
            let conn = lock_state(&self.conn);
            let repo = self.revisions_repo(&conn);
            repo.mark_apply_failed_for(principal, revision_id.as_str(), &reason, now)
                .map_err(|e| PolicyError::StorageFailure {
                    operation: "mark_apply_failed",
                    message: e.to_string(),
                })?;
        }
        self.marker_store
            .clear()
            .map_err(PolicyError::MarkerWriteFailed)?;
        self.audit.emit(ActivationAuditEvent::RevisionRejected {
            principal: principal.to_string(),
            revision_id: revision_id.as_str().to_string(),
            reason: reason.clone(),
            sid_failures: sid_failures.clone(),
        });
        Ok(ActivationOutcome::PreFlightFailed {
            rejected_revision: revision_id.clone(),
            sid_failures,
        })
    }
}

fn push_revert_failures(reason: &mut String, failures: &[(String, String)]) {
    if failures.is_empty() {
        return;
    }
    reason.push_str(&format!(
        "; revert failed for {} SID(s): {}",
        failures.len(),
        failures
            .iter()
            .map(|(s, m)| format!("{s}={m}"))
            .collect::<Vec<_>>()
            .join("; ")
    ));
}
