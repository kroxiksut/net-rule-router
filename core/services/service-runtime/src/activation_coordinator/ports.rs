//! What the coordinator needs from the outside: a dispatcher that applies,
//! an audit emitter, a clock and an id generator.
//!
//! Split out of `activation_coordinator`; the code is unchanged.

use super::*;

// ── Dispatcher abstraction ────────────────────────────────────────────────────

/// Per-SID failure surfaced by [`RulesApplyDispatcher`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchFailure {
    pub sid: String,
    pub message: String,
}

/// The activation and consumer this dispatcher invocation was asked to serve.
#[derive(Clone, PartialEq, Eq)]
pub struct ApplyDispatchContext {
    pub attempt_id: String,
    pub revision_id: RevisionId,
    pub revision_owner: String,
    pub target_sid: String,
}

/// Mechanism results from this invocation. Windows routes and the DNS
/// dependency are unobserved by this dispatch. These results describe the call
/// and its inputs, without attesting to the state of the OS.
pub enum ApplyDispatchReport {
    WindowsFilters(Box<crate::per_sid_orchestrator::SidFilterReconcileReport>),
    LinuxCycle(Box<LinuxDispatchReport>),
}

/// Bounded facts from one whole-machine cycle, projected for one consumer.
/// The filter totals describe the whole submission, never one user's filters.
#[derive(Default)]
pub struct LinuxDispatchReport {
    applying_input: Option<crate::principal_enforcement::PolicyBookInput>,
    pub(crate) filters: Option<LinuxDispatchFilters>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinuxDispatchFilters {
    pub observation: nrr_platform_api::enforcement::FilterApplyObservation,
    pub cycle_applied: usize,
    pub cycle_skipped: usize,
    pub cycle_failed: usize,
}

impl LinuxDispatchReport {
    pub fn from_cycle(
        context: &ApplyDispatchContext,
        outcome: &crate::principal_enforcement::CycleOutcome,
    ) -> Self {
        use crate::principal_enforcement::CycleOutcome;

        let CycleOutcome::Applied {
            book_inputs,
            filter_observation,
            held_back,
            report,
            ..
        } = outcome
        else {
            return Self::default();
        };
        let applying_input = if held_back.contains(&context.target_sid) {
            None
        } else {
            book_inputs
                .iter()
                .find(|input| applying_input_matches(input, context))
                .cloned()
        };
        Self {
            applying_input,
            filters: Some(LinuxDispatchFilters {
                observation: *filter_observation,
                cycle_applied: report.applied,
                cycle_skipped: report.skipped,
                cycle_failed: report.failed,
            }),
        }
    }

    fn observed_consumer(&self, expected: &ApplyDispatchContext) -> bool {
        self.applying_input
            .as_ref()
            .is_some_and(|input| applying_input_matches(input, expected))
    }
}

fn applying_input_matches(
    input: &crate::principal_enforcement::PolicyBookInput,
    expected: &ApplyDispatchContext,
) -> bool {
    input.consumer == expected.target_sid && applying_source_matches(&input.source, expected)
}

fn applying_source_matches(
    source: &crate::per_sid_orchestrator::BookSource,
    expected: &ApplyDispatchContext,
) -> bool {
    use crate::per_sid_orchestrator::BookSource;

    matches!(source, BookSource::Applying { owner, activation: Some(activation), .. }
        if owner == &expected.revision_owner
            && activation.revision_id == expected.revision_id
            && activation.attempt_id == expected.attempt_id)
}

#[cfg(test)]
mod dispatch_projection_tests {
    use super::*;
    use crate::per_sid_orchestrator::{
        ActivationBookIdentity, BookSource, FilterReconcileDisposition, SidFilterReconcileReport,
    };
    use crate::principal_enforcement::{CycleOutcome, PolicyBookInput};
    use nrr_platform_api::enforcement::{ApplyReport, FilterApplyObservation};

    #[test]
    fn linux_dispatch_projects_only_a_fresh_input_for_its_consumer_and_owner() {
        let context = ApplyDispatchContext {
            attempt_id: "attempt".to_owned(),
            revision_id: RevisionId::from_prefixed_string("rev-1".to_owned()).expect("id"),
            revision_owner: "owner".to_owned(),
            target_sid: "consumer".to_owned(),
        };
        let outcome =
            |consumer: &str, owner: &str, revision: &str, attempt: &str, held_back: Vec<String>| {
                CycleOutcome::Applied {
                    principals: vec![consumer.to_owned()],
                    filter_observation: FilterApplyObservation::Submitted,
                    book_inputs: vec![PolicyBookInput {
                        consumer: consumer.to_owned(),
                        source: BookSource::Applying {
                            owner: owner.to_owned(),
                            generation: 17,
                            activation: Some(ActivationBookIdentity {
                                revision_id: RevisionId::from_prefixed_string(revision.to_owned())
                                    .expect("id"),
                                attempt_id: attempt.to_owned(),
                            }),
                        },
                        decode_generation: 17,
                    }],
                    report: ApplyReport {
                        applied: 11,
                        skipped: 2,
                        failed: 1,
                        notes: Vec::new(),
                    },
                    changed: true,
                    delta: None,
                    unprotected: Vec::new(),
                    guarded: 0,
                    routes: None,
                    held_back,
                }
            };
        for cycle in [
            outcome("someone-else", "owner", "rev-1", "attempt", Vec::new()),
            outcome("consumer", "other-owner", "rev-1", "attempt", Vec::new()),
            outcome(
                "consumer",
                "owner",
                "rev-1",
                "attempt",
                vec!["consumer".to_owned()],
            ),
        ] {
            let report = LinuxDispatchReport::from_cycle(&context, &cycle);
            assert!(!report.observed_consumer(&context));
        }
        let report = LinuxDispatchReport::from_cycle(
            &context,
            &outcome("consumer", "owner", "rev-1", "attempt", Vec::new()),
        );
        assert!(report.observed_consumer(&context));
        assert!(
            report.filters
                == Some(LinuxDispatchFilters {
                    observation: FilterApplyObservation::Submitted,
                    cycle_applied: 11,
                    cycle_skipped: 2,
                    cycle_failed: 1,
                })
        );
        for (revision, attempt) in [("rev-older", "attempt"), ("rev-1", "older-attempt")] {
            let cycle = outcome("consumer", "owner", revision, attempt, Vec::new());
            assert!(
                !LinuxDispatchReport::from_cycle(&context, &cycle).observed_consumer(&context),
                "a Linux submission for a different revision or attempt cannot describe this activation"
            );
        }
    }

    #[test]
    fn windows_dispatch_does_not_claim_the_requested_revision_when_its_book_is_unknown() {
        let context = ApplyDispatchContext {
            attempt_id: "attempt".to_owned(),
            revision_id: RevisionId::from_prefixed_string("rev-1".to_owned()).expect("id"),
            revision_owner: "owner".to_owned(),
            target_sid: "consumer".to_owned(),
        };
        let receipt = |book_source| ApplyDispatchReceipt::Reported {
            context: context.clone(),
            report: ApplyDispatchReport::WindowsFilters(Box::new(SidFilterReconcileReport {
                sid: context.target_sid.clone(),
                book_source: Some(book_source),
                book_decode_generation: 0,
                filters_added: 0,
                live_total: 1,
                disposition: FilterReconcileDisposition::MatchedTrackedIds,
                prior_withdrawal: None,
            })),
        };
        assert!(matches!(
            receipt(BookSource::Applying {
                owner: context.revision_owner.clone(),
                generation: 1,
                activation: Some(ActivationBookIdentity {
                    revision_id: context.revision_id.clone(),
                    attempt_id: context.attempt_id.clone(),
                }),
            })
            .for_context(&context),
            ScopedDispatchReceipt::Reported(_)
        ));
        assert!(
            matches!(
                receipt(BookSource::Untracked).for_context(&context),
                ScopedDispatchReceipt::ConsumerUnobserved
            ),
            "matching a requested SID alone cannot identify the Windows compilation input"
        );
    }
}

pub enum ApplyDispatchReceipt {
    Unreported,
    Reported {
        context: ApplyDispatchContext,
        report: ApplyDispatchReport,
    },
}

pub enum ScopedDispatchReceipt<'a> {
    Unreported,
    ContextMismatch,
    ConsumerUnobserved,
    Reported(&'a ApplyDispatchReport),
}

impl ApplyDispatchReceipt {
    pub fn for_context(&self, expected: &ApplyDispatchContext) -> ScopedDispatchReceipt<'_> {
        match self {
            Self::Unreported => ScopedDispatchReceipt::Unreported,
            Self::Reported { context, .. } if context != expected => {
                ScopedDispatchReceipt::ContextMismatch
            }
            Self::Reported {
                report: ApplyDispatchReport::WindowsFilters(report),
                ..
            } if report.sid != expected.target_sid => ScopedDispatchReceipt::ContextMismatch,
            Self::Reported {
                report: ApplyDispatchReport::WindowsFilters(report),
                ..
            } if !report
                .book_source
                .as_ref()
                .is_some_and(|source| applying_source_matches(source, expected)) =>
            {
                ScopedDispatchReceipt::ConsumerUnobserved
            }
            Self::Reported {
                report: ApplyDispatchReport::LinuxCycle(report),
                ..
            } if !report.observed_consumer(expected) => ScopedDispatchReceipt::ConsumerUnobserved,
            Self::Reported { report, .. } => ScopedDispatchReceipt::Reported(report),
        }
    }
}

/// The legacy result decides activation and rollback. Its accompanying
/// observation describes the mechanism call when one was reported.
pub struct ObservedApplyDispatch {
    pub result: Result<(), DispatchFailure>,
    pub receipt: ApplyDispatchReceipt,
}

/// Bridge from the activation coordinator (rules-content-agnostic) to
/// the platform-aware apply layer (production wraps
/// `PerSidApplyOrchestrator` plus the rule-engine integration).
///
/// All methods are synchronous and return per-SID outcomes. They MUST
/// be re-entrant for the same SID — Phase 2 may call `apply_for_sid`
/// then on `AllOrNothing` failure call `revert_for_sid` to restore the
/// previous rules.
pub trait RulesApplyDispatcher: Send + Sync {
    /// Compute the per-SID action plan summary for a hypothetical apply
    /// of `rules_json` against this SID's current bindings. Used by
    /// `dry_run_rules`. Pure (no platform mutation).
    fn dry_run_for_sid(
        &self,
        sid: &str,
        rules_json: &str,
    ) -> Result<SidActionPlanSummary, DispatchFailure>;

    /// Run pre-flight checks for `sid` against `rules_json`. Returns
    /// warnings (informational) — caller decides if `PreFlightCategory`
    /// upgrades to a blocking failure (mode `PreFlightThenAllOrNothing`).
    fn pre_flight_for_sid(
        &self,
        sid: &str,
        rules_json: &str,
    ) -> Result<Vec<PreFlightWarning>, DispatchFailure>;

    /// Both answers a preview needs, from ONE compute.
    ///
    /// [`Self::dry_run_for_sid`] and [`Self::pre_flight_for_sid`] read the same
    /// per-SID plan, and deriving that plan IS the cost of a preview — the whole
    /// filter set for the SID, one FQDN-cache query per rule. Asking twice
    /// doubled every "save and review" click for nothing, and the preview holds
    /// the client's single in-flight slot while it runs. So the preview path
    /// asks once, here.
    ///
    /// The pre-flight half returns warnings rather than a `Result`: a SID whose
    /// checks cannot run contributes nothing, which is what the caller already
    /// did with the error. The plan half keeps its `Err` — the caller turns it
    /// into an `InvalidRulesContent` warning that names the SID.
    ///
    /// Default: the two separate calls, so an implementation with nothing to
    /// share needs no change.
    fn plan_with_pre_flight_for_sid(
        &self,
        sid: &str,
        rules_json: &str,
    ) -> (
        Result<SidActionPlanSummary, DispatchFailure>,
        Vec<PreFlightWarning>,
    ) {
        (
            self.dry_run_for_sid(sid, rules_json),
            self.pre_flight_for_sid(sid, rules_json).unwrap_or_default(),
        )
    }

    /// Apply `rules_json` to `sid` (Phase 2). Real impl: recompile per
    /// `PerSidApplyOrchestrator::recompile_for_sid`.
    fn apply_for_sid(&self, sid: &str, rules_json: &str) -> Result<(), DispatchFailure>;

    fn apply_for_sid_observed(
        &self,
        context: &ApplyDispatchContext,
        rules_json: &str,
    ) -> ObservedApplyDispatch {
        ObservedApplyDispatch {
            result: self.apply_for_sid(&context.target_sid, rules_json),
            receipt: ApplyDispatchReceipt::Unreported,
        }
    }

    /// Revert `sid` to `previous_rules_json`. Real impl: recompile to
    /// the previous content. Used by `AllOrNothing` rollback path.
    fn revert_for_sid(&self, sid: &str, previous_rules_json: &str) -> Result<(), DispatchFailure>;
}

// ── Audit emitter ─────────────────────────────────────────────────────────────

/// Audit events emitted by the coordinator. Real impl writes to the
/// audit NDJSON via `nrr-diagnostics`; tests use [`NoopActivationAudit`].
///
/// `principal` is whose revision the event is about: the audit record is
/// filed under it, so another user never reads it, and the status push is
/// addressed to them (to everyone for the baseline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivationAuditEvent {
    RevisionSubmitted {
        principal: String,
        revision_id: String,
        content_hash: String,
        source: RulesRevisionSource,
        correlation_id: String,
        was_dedup: bool,
    },
    DryRunRequested {
        principal: String,
        revision_id: String,
        correlation_id: String,
    },
    TokenIssued {
        principal: String,
        revision_id: String,
        token: String,
        ttl_secs: i64,
    },
    TokenConsumed {
        principal: String,
        revision_id: String,
        token: String,
    },
    ActivationStarted {
        principal: String,
        revision_id: String,
        attempt_id: String,
        previous_revision_id: Option<String>,
        sid_snapshot: Vec<String>,
        policy: ApplyFailurePolicy,
    },
    PreFlightPassed {
        principal: String,
        revision_id: String,
        sids: Vec<String>,
    },
    PreFlightFailed {
        principal: String,
        revision_id: String,
        sid_failures: Vec<(String, String)>,
    },
    PreFlightPassedButApplyFailed {
        principal: String,
        revision_id: String,
        sid_failures: Vec<(String, String)>,
    },
    RevisionActivated {
        principal: String,
        revision_id: String,
        previous_revision_id: Option<String>,
        succeeded_sids: Vec<String>,
        drift_sids: Vec<(String, String)>,
    },
    RevisionRejected {
        principal: String,
        revision_id: String,
        reason: String,
        sid_failures: Vec<(String, String)>,
    },
    RollbackRequested {
        principal: String,
        target: String,
        correlation_id: String,
    },
    RolledBack {
        principal: String,
        from_revision_id: Option<String>,
        to_revision_id: String,
        correlation_id: String,
        drift_count: usize,
    },
    /// A principal discarded its per-SID rule divergence
    /// and fell back to the admin baseline. `deleted_revisions` is how
    /// many of the principal's revision rows were removed.
    ResetToBaseline {
        principal: String,
        deleted_revisions: usize,
        correlation_id: String,
    },
    /// The boot-time integrity sweep found `principal`'s active revision
    /// unsigned, tampered, or over the Free rule cap and rolled it back
    /// (or cleared it, when `trusted_source_revision_id` is `None`).
    ActiveIntegrityRejected {
        principal: String,
        rejected_revision_id: String,
        reason: RevisionRejectReason,
        rejected_user_rule_count: usize,
        trusted_source_revision_id: Option<String>,
        trusted_user_rule_count: Option<usize>,
        new_active_revision_id: Option<String>,
    },
}

/// Receives audit events emitted during activation/rollback.
pub trait ActivationAuditEmitter: Send + Sync {
    fn emit(&self, event: ActivationAuditEvent);

    /// Records the consumer's dispatch observation separately from the
    /// revision's terminal state and existing audit events.
    fn dispatch_observed(
        &self,
        _context: &ApplyDispatchContext,
        _receipt: ScopedDispatchReceipt<'_>,
        _dispatch_ok: bool,
    ) {
    }
}

/// Discards every event. Use in tests that do not assert on the audit
/// trail.
pub struct NoopActivationAudit;

impl ActivationAuditEmitter for NoopActivationAudit {
    fn emit(&self, _event: ActivationAuditEvent) {}
}

// ── Time + ID abstractions ────────────────────────────────────────────────────

/// Wall-clock seconds source. Production uses `SystemTime::now`; tests
/// inject a fixed value.
pub trait Clock: Send + Sync {
    fn now_secs(&self) -> i64;
}

/// Generates new revision IDs, confirmation tokens, and apply attempt
/// IDs. Production builds them from the clock plus a counter — no CSPRNG in
/// this tree; tests use a deterministic counter so assertions are stable.
pub trait IdGenerator: Send + Sync {
    fn new_revision_id(&self) -> RevisionId;
    fn new_token(&self) -> String;
    fn new_attempt_id(&self) -> String;
}
