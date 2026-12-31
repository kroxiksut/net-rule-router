//! Applying a plan: install, reconcile, remove, clean up.
//!
//! The other half of the orchestrator's impl. The plan (what filters a policy
//! compiles to) lives in `super::plan`; this is what happens to the kernel once
//! the plan exists — including the locking that keeps two triggers for one SID
//! from interleaving.

use super::readback_hosts::same_v4_hosts;
use super::*;
use nrr_platform_api::types::WfpFilterRecord;
use nrr_platform_api::wfp::{RetireHeld, WfpReplaceError, WfpReplaceOutcome};

mod managed_dns;
#[cfg(test)]
mod managed_dns_tests;

struct ReconcileContext<'a> {
    book: Option<&'a crate::enforced_addresses::ReadbackBook>,
    audit_note: &'a str,
    audit_no_op: bool,
}

/// Process-local bookkeeping only. Neither list proves that a filter exists
/// in the kernel, and an empty list after restart proves nothing about WFP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedLocalTracking {
    pub acknowledged: Vec<String>,
    pub uncertain: Vec<String>,
}

/// Compare the fields available in WFP readback. The app ID cannot be decoded
/// to a path, so an app-scoped spec cannot establish address evidence here.
fn readback_matches_spec(record: &WfpFilterRecord, spec: &WfpFilterSpec) -> bool {
    record.address_projection_complete
        && spec.app_pattern.is_none()
        && record.app_pattern.is_none()
        && record.id.raw == spec.id.raw
        && record.layer == spec.layer
        && record.action == spec.action
        && record.weight == spec.weight
        && record.user_sid == spec.user_sid
        && record.local_interface_luid == spec.local_interface_luid
        && same_v4_hosts(
            record.remote_ip,
            &record.remote_ip_set,
            spec.remote_ip,
            &spec.remote_ip_set,
        )
        && same_v6_destinations(record, spec)
        && record.remote_port == spec.remote_port
        && record.remote_subnet == spec.remote_subnet
        && record.remote_subnet_set == spec.remote_subnet_set
        && record.ip_protocol == spec.ip_protocol
}

/// WFP reports a lone IPv6 address as a prefix even when the submitted
/// filter used a packed one-element host set. Never widen a shorter prefix.
fn same_v6_destinations(record: &WfpFilterRecord, spec: &WfpFilterSpec) -> bool {
    let a = record.remote_ip_set_v6.as_slice();
    let b = spec.remote_ip_set_v6.as_slice();
    match (record.remote_subnet_v6, a, spec.remote_subnet_v6, b) {
        (Some((ip, 128)), [], None, [host]) | (None, [host], Some((ip, 128)), []) => ip == *host,
        (Some(left), [], Some(right), []) => left == right,
        (None, _, None, _) => a == b,
        _ => false,
    }
}

impl PerSidApplyOrchestrator {
    /// Read local tracking while excluding this orchestrator's filter writes.
    /// Fail on contention, poisoned state, or unadopted orphan IDs. A caller
    /// still needs independently complete kernel inventory, including after
    /// restart; this method cannot supply it.
    pub fn managed_local_tracking(&self) -> Result<ManagedLocalTracking, String> {
        let _filter_state = self
            .filter_state_lock
            .try_lock()
            .map_err(|_| "managed filter tracking is busy or unavailable")?;
        let orphans = self
            .pending_orphans
            .try_lock()
            .map_err(|_| "managed orphan tracking is busy or unavailable")?;
        if orphans.is_some() {
            return Err("managed orphan tracking has not been reconciled".into());
        }
        let state = self
            .state
            .try_lock()
            .map_err(|_| "managed filter tracking is busy or unavailable")?;
        if state.len() > nrr_storage::managed_policy_transition::MAX_SUBJECTS {
            return Err("managed filter tracking exceeds the subject limit".into());
        }
        let mut acknowledged = Vec::new();
        let mut uncertain = Vec::new();
        for (sid, entry) in state.iter() {
            if sid.is_empty() || sid != &entry.sid {
                return Err("managed filter tracking has an invalid subject key".into());
            }
            if entry.replay_required || !entry.uncertain.is_empty() {
                uncertain.push(sid.clone());
            } else if !entry.installed.is_empty() {
                acknowledged.push(sid.clone());
            }
        }
        acknowledged.sort();
        uncertain.sort();
        Ok(ManagedLocalTracking {
            acknowledged,
            uncertain,
        })
    }

    /// Snapshot of the SIDs currently holding filter sets. Sorted for
    /// deterministic test assertions.
    pub fn installed_sids(&self) -> Vec<String> {
        let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<String> = g.keys().cloned().collect();
        out.sort();
        out
    }

    /// Last acknowledged IDs; a failed replacement can require full replay.
    pub fn installed_filter_ids(&self, sid: &str) -> Vec<WfpFilterId> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(sid)
            .map(|s| s.installed.clone())
            .unwrap_or_default()
    }

    pub fn filter_count_for(&self, sid: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(sid)
            .map(|s| s.installed.len())
            .unwrap_or(0)
    }

    /// Read back the candidate set as a unit. An absent key or unreadable
    /// enumeration leaves no evidence for DNS to use.
    pub(super) fn verify_installed_filters_live(
        &self,
        sid: &str,
        installed_ids: &[WfpFilterId],
    ) -> Option<Vec<WfpFilterRecord>> {
        if installed_ids.is_empty() {
            return Some(Vec::new());
        }
        let expected: HashSet<_> = installed_ids.iter().map(|id| id.raw).collect();
        match self.session.enumerate_our_filters_complete() {
            Ok(mut live) => {
                live.retain(|record| expected.contains(&record.id.raw));
                let live_ids: HashSet<_> = live.iter().map(|r| r.id.raw).collect();
                let phantom = expected.difference(&live_ids).count();
                if phantom > 0 {
                    tracing::error!(
                        target: "nrr::per_sid_orchestrator",
                        msg_key = "persid-apply-phantom-filters",
                        sid,
                        phantom,
                        expected = expected.len(),
                        "verify-after-apply: filters recorded as installed are NOT live in WFP (phantom) — real enforcement is weaker than reported",
                    );
                    return None;
                } else {
                    tracing::debug!(
                        target: "nrr::per_sid_orchestrator",
                        sid,
                        verified = expected.len(),
                        "verify-after-apply: every installed filter confirmed live in WFP",
                    );
                }
                Some(live)
            }
            Err(e) => {
                tracing::warn!(
                    target: "nrr::per_sid_orchestrator",
                    msg_key = "persid-apply-verify-enumerate-failed",
                    sid,
                    error = %e,
                    "verify-after-apply: could not enumerate live WFP filters (skipping check)",
                );
                None
            }
        }
    }

    fn verify_and_publish_address_evidence(
        &self,
        sid: &str,
        ids: &[WfpFilterId],
        specs: &[WfpFilterSpec],
        book: Option<&crate::enforced_addresses::ReadbackBook>,
    ) {
        // This is diagnostic only. App conditions cannot be represented by the
        // address readback record, and must never publish address evidence.
        let app_guards: Vec<_> = specs
            .iter()
            .filter(|spec| spec.is_app_guard_candidate())
            .take(nrr_platform_api::types::MAX_APP_GUARD_READBACK_FILTERS + 1)
            .cloned()
            .collect();
        if !app_guards.is_empty() {
            match self.session.verify_app_guard_pairs(&app_guards) {
                Ok(true) => tracing::debug!(
                    target: "nrr::per_sid_orchestrator",
                    sid,
                    filters = app_guards.len(),
                    "App guard conditions matched in sequential WFP readback"
                ),
                Ok(false) => tracing::debug!(
                    target: "nrr::per_sid_orchestrator",
                    sid,
                    filters = app_guards.len(),
                    "App guard conditions could not be confirmed"
                ),
                Err(error) => tracing::debug!(
                    target: "nrr::per_sid_orchestrator",
                    sid,
                    %error,
                    "App guard readback failed"
                ),
            }
        }
        let register = crate::enforced_addresses::global_enforced_addresses();
        let ticket = register.begin_readback_for_book(sid, book);
        if let Some(mut records) = self.verify_installed_filters_live(sid, ids) {
            let by_id: std::collections::HashMap<_, _> =
                specs.iter().map(|spec| (spec.id.raw, spec)).collect();
            let mut observed = HashSet::new();
            if by_id.len() != specs.len() || records.iter().any(|row| !observed.insert(row.id.raw))
            {
                register.cancel_readback(ticket);
                return;
            }
            let before = records.len();
            records.retain(|record| {
                by_id
                    .get(&record.id.raw)
                    .is_some_and(|spec| readback_matches_spec(record, spec))
            });
            tracing::debug!(
                target: "nrr::per_sid_orchestrator",
                sid,
                comparable = records.len(),
                not_comparable = before - records.len(),
                "Compared observable WFP conditions before publishing DNS address evidence"
            );
            Self::publish_enforced_addresses(ticket, &records);
        } else {
            register.cancel_readback(ticket);
        }
    }

    /// Take this SID's apply lock. Held for the whole compute-and-apply, so two
    /// triggers cannot interleave and leave the engine holding a set neither of
    /// them decided on.
    // pub(super): the tests for this live in a sibling module and call it directly.
    pub(super) fn apply_lock_for(&self, sid: &str) -> Arc<Mutex<()>> {
        Arc::clone(
            self.apply_locks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .entry(sid.to_string())
                .or_default(),
        )
    }

    fn begin_filter_write(
        &self,
    ) -> Result<crate::enforcement_write_gate::OrdinaryWrite<'_>, OrchestratorError> {
        self.enforcement_writes
            .ordinary()
            .map_err(|error| OrchestratorError::WfpFailed(error.to_string()))
    }

    pub fn install_for_sid(&self, sid: &str) -> Result<usize, OrchestratorError> {
        self.install_for_sid_observed(sid)
            .map(|report| report.filters_added)
    }

    /// Install filters and return the observation for the book actually used.
    pub fn install_for_sid_observed(
        &self,
        sid: &str,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        let lock = self.apply_lock_for(sid);
        let _apply_guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        self.install_for_sid_with(sid, None)
    }

    /// Derive what applying `rules` to `sid` WOULD do, touching nothing.
    ///
    /// The compute is the only thing that knows the real answer — how many
    /// filters, whether two of them collide on id, which app rules resolve to no
    /// executable — so a preview has to run it. What it must not do is publish:
    /// the same function normally refreshes the live status the GUI reads about
    /// the CURRENT policy (block-all posture, unresolved apps, spared shared
    /// IPs, the posture log latch, pending rebind requests). Every one of those
    /// is gated on [`ComputeIntent`], and `preview_for_sid` passes
    /// `Preview` — see the enum's doc for why.
    pub fn preview_for_sid(
        &self,
        sid: &str,
        rules: &ActiveRulesSnapshot,
    ) -> Result<SidApplyPreview, OrchestratorError> {
        let installed_now = self.filter_count_for(sid);
        let computed = self.compute_filters_for_sid(
            sid,
            false,
            Some(RulesOverride::Supplied(rules)),
            ComputeIntent::Preview,
        )?;
        let plan = match computed {
            ComputedFilterSet::Install(plan) => plan,
            ComputedFilterSet::NoPolicy { .. } => {
                return Ok(SidApplyPreview {
                    sid: sid.to_string(),
                    enforceable: false,
                    filters: 0,
                    installed_now,
                    // Nothing enforceable means everything installed would go.
                    additions: 0,
                    removals: installed_now,
                    colliding_filter_ids: Vec::new(),
                    unresolved_apps: Vec::new(),
                    secondary_binding_unresolved: false,
                });
            }
        };
        // Two specs sharing an id would have the second silently replace the
        // first in the engine, so the plan quietly enforces less than it says.
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut colliding: Vec<u64> = plan
            .filters
            .iter()
            .filter(|spec| !seen.insert(spec.id.raw))
            .map(|spec| spec.id.raw)
            .collect();
        colliding.sort_unstable();
        colliding.dedup();
        // A configured secondary the OS cannot resolve is why a leak guard sits
        // fail-closed. Asked here rather than carried out of the compute: the
        // resolver is the same one the compute consults, and it answers without
        // deriving anything.
        let secondary_binding_unresolved = self
            .policy_source
            .load_for_sid(sid)
            .is_some_and(|policy| policy.secondary.is_some())
            && (self.kill_switch_resolver)(sid, &(self.machine_reader)()).is_none();
        // The diff is over filter IDS, which are derived from each spec's own
        // identity: an unchanged policy produces the same ids, so this reads 0/0
        // instead of "replace all N". Callers depend on that distinction —
        // "already on baseline" is exactly a zero diff.
        let installed_ids: std::collections::HashSet<u64> = {
            let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.get(sid)
                .map(|s| s.installed.iter().map(|id| id.raw).collect())
                .unwrap_or_default()
        };
        let planned_ids: std::collections::HashSet<u64> =
            plan.filters.iter().map(|spec| spec.id.raw).collect();
        let additions = planned_ids.difference(&installed_ids).count();
        let removals = installed_ids.difference(&planned_ids).count();
        Ok(SidApplyPreview {
            sid: sid.to_string(),
            enforceable: true,
            filters: plan.filters.len(),
            installed_now,
            additions,
            removals,
            colliding_filter_ids: colliding,
            unresolved_apps: plan.unresolved_apps,
            secondary_binding_unresolved,
        })
    }

    /// Whether a filter ADD is still allowed. A filter installed after the stop
    /// teardown began outlives the process — the WFP session is non-dynamic, so
    /// nothing takes it down when we exit, and it keeps dropping traffic with no
    /// service left to lift it. Checked at entry AND right before the engine
    /// call: a pass that entered before the latch is still running.
    /// Whether the filtering engine has handed out a session.
    pub fn engine_open(&self) -> bool {
        self.session.is_open()
    }

    /// Whether the filtering engine has yet to hand out a session. Until it
    /// does, a pass is a quiet no-op: the opener settles every user once it
    /// lands, and a refusal recorded on every tick would bury that one fact.
    pub(super) fn engine_pending(&self, stage: &'static str) -> bool {
        if self.session.is_open() {
            return false;
        }
        tracing::debug!(
            target: "nrr::per_sid_orchestrator",
            stage,
            "filtering engine not open yet — pass skipped",
        );
        true
    }

    fn adds_refused(&self, sid: &str, stage: &'static str) -> bool {
        if !(self.teardown_gate)() {
            return false;
        }
        tracing::info!(
            target: "nrr::per_sid_orchestrator",
            msg_key = "persid-apply-adds-refused-teardown",
            sid = %sid,
            stage,
            "teardown in progress — filter adds refused (an added filter outlives the process)",
        );
        true
    }

    fn install_for_sid_with(
        &self,
        sid: &str,
        rules_override: Option<RulesOverride<'_>>,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        if sid.is_empty() {
            return Err(OrchestratorError::EmptySid);
        }
        if self.adds_refused(sid, "install") || self.engine_pending("install") {
            return Ok(SidFilterReconcileReport::skipped(sid));
        }
        // The admin baseline is never enforced as its own machine-wide
        // filter set — it only reaches the wire as a per-user read-through
        // when a real SID has no revision of its own. With nobody logged
        // in, `reconcile` installs nothing, so the baseline itself never
        // gets a filter set. This guard makes that invariant explicit.
        if sid == nrr_domain::user_principal::BASELINE_PRINCIPAL {
            return Err(OrchestratorError::BaselineNotRoutable);
        }
        let (was_known, previously_installed, replay_required) = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.get(sid).map_or((false, Vec::new(), false), |entry| {
                (true, entry.owned_ids(), entry.replay_required)
            })
        };
        // Derive the full filter set (rule-driven + leak-guard) via the shared
        // `compute_filters_for_sid` path. No policy installs nothing but still
        // records the SID so a later on_disconnect / recompile stays consistent.
        // A book or policy row that does not read is this user's failure, and
        // the health card hears of it the same way as a refused filter set.
        let computed =
            match self.compute_filters_for_sid(sid, true, rules_override, ComputeIntent::Apply) {
                Ok(computed) => computed,
                Err(e) => {
                    self.emit_audit(
                        sid,
                        PerSidApplyAuditKind::Failed,
                        0,
                        &format!("install for {sid}: {e}"),
                    );
                    return Err(e);
                }
            };
        let ComputedPlan {
            filters,
            without_route_policy,
            book_source,
            book_decode_generation,
            ..
        } = match computed {
            ComputedFilterSet::NoPolicy {
                book_source,
                book_decode_generation,
            } => {
                // No policy → record the SID as known (so a later on_disconnect
                // doesn't panic) but install nothing. Anything this SID was
                // carrying has to come down: the empty state would otherwise
                // orphan it.
                let disposition = self.withdraw_policy_filters(
                    sid,
                    &previously_installed,
                    PerSidApplyAuditKind::Applied,
                )?;
                return Ok(SidFilterReconcileReport::from_book(
                    sid,
                    book_source,
                    book_decode_generation,
                    FilterDiffReport::no_additions(disposition),
                ));
            }
            ComputedFilterSet::Install(plan) => plan,
        };
        // Route before block — same ordering invariant the reconcile enforces
        // (see `reconcile_to_desired`). A cold install lands the whole pin set
        // at once, so every destination it covers must already be routed.
        // The route pass can change the path before the filters are replaced.
        // Withdraw this SID's DNS evidence first; leave the filters in place.
        crate::enforced_addresses::global_enforced_addresses().forget(sid);
        self.sync_routes_before_pins(sid, &filters);
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // Check after waiting for teardown's filter-state lock as well.
        if self.adds_refused(sid, "install-apply") {
            return Ok(SidFilterReconcileReport::from_book(
                sid,
                book_source,
                book_decode_generation,
                FilterDiffReport::no_additions(FilterReconcileDisposition::Skipped),
            ));
        }
        crate::enforced_addresses::global_enforced_addresses().forget(sid);
        // A lost response still owes these keys to retry and crash cleanup.
        if let Some(ledger) = self.ledger.as_ref() {
            let planned: Vec<WfpFilterId> = filters.iter().map(|s| s.id).collect();
            ledger.record(&planned);
        }
        let mode = (self.failure_mode)();
        let (apply_outcome, submitted) =
            match self.execute_owned_replacement(sid, &filters, &previously_installed, mode) {
                Ok(o) => o,
                Err(e) => {
                    self.remember_replacement_failure(sid, &previously_installed, &filters, &e);
                    let msg = format!("install for {sid}: {e:?}");
                    self.emit_audit(sid, PerSidApplyAuditKind::Failed, 0, &msg);
                    return Err(OrchestratorError::WfpFailed(msg));
                }
            };
        // Record only the filters that actually installed — best-effort may
        // have skipped some un-materializable ones. Deleting a never-added
        // id later is idempotent, but tracking the real set keeps
        // `filter_count_for` honest.
        let skipped: std::collections::HashSet<u64> =
            apply_outcome.skipped.iter().map(|s| s.id.raw).collect();
        let installed_ids: Vec<WfpFilterId> = filters
            .iter()
            .map(|s| s.id)
            .filter(|id| !skipped.contains(&id.raw))
            .collect();
        let count = installed_ids.len();
        let tracked_ids =
            self.tracked_after_install(sid, &previously_installed, &installed_ids, &apply_outcome);
        if apply_outcome.retire_held.is_some()
            && (without_route_policy
                || self.has_unretired_permit(&previously_installed, &installed_ids, &apply_outcome))
        {
            self.retain_filter_tracking(sid, tracked_ids);
            return Err(self.retirement_failure(sid));
        }
        if without_route_policy {
            self.publish_withdrawn_route_policy(sid, &filters);
        }
        // A successful submission is insufficient when the replacement was
        // partial. Publish DNS address evidence only from a complete readback.
        if !without_route_policy
            && apply_outcome.skipped.is_empty()
            && apply_outcome.retire_held.is_none()
        {
            let book =
                crate::enforced_addresses::ReadbackBook::new(&book_source, book_decode_generation);
            self.verify_and_publish_address_evidence(sid, &installed_ids, &filters, book.as_ref());
        }
        // Destinations this set scopes to, deduplicated. Compared against the
        // previous install BEFORE the state is replaced.
        let (destinations, secondary_resolved) = Self::coverage_of(&filters);
        let networks = Self::rule_networks_of(sid, &filters);
        self.tear_down_flows_to_new_destinations(
            sid,
            &filters,
            &destinations,
            &networks,
            secondary_resolved,
        );
        let (tracked_ids, uncertain_ids): (Vec<_>, Vec<_>) = tracked_ids
            .into_iter()
            .partition(|id| !replay_required || !skipped.contains(&id.raw));
        let live_total = tracked_ids.len();
        self.upsert_state_with_destinations(
            sid,
            tracked_ids,
            destinations,
            networks,
            secondary_resolved,
        );
        if replay_required && !apply_outcome.skipped.is_empty() {
            self.remember_uncertain_filters(sid, &uncertain_ids, &[]);
        }
        let kind = if was_known {
            PerSidApplyAuditKind::Updated
        } else {
            PerSidApplyAuditKind::Applied
        };
        if apply_outcome.skipped.is_empty() {
            // Log success at info, not just audit, so "did enforcement arm?"
            // is answerable directly from NDJSON.
            tracing::info!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-filters-installed",
                sid,
                installed = count,
                "per-SID WFP filter set installed",
            );
            self.emit_audit(sid, kind, count as u32, "ok");
        } else {
            let n = apply_outcome.skipped.len();
            tracing::warn!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-best-effort-skipped",
                sid,
                installed = count,
                skipped = n,
                "per-SID apply completed best-effort — some rules were not enforceable on this host"
            );
            self.emit_audit(
                sid,
                kind,
                count as u32,
                &format!("ok ({n} rule(s) skipped — not enforceable on this host)"),
            );
        }
        let disposition = if submitted {
            FilterReconcileDisposition::Submitted {
                skipped_filters: apply_outcome.skipped.len(),
                retirement_held: apply_outcome.retire_held.is_some(),
            }
        } else if previously_installed.is_empty() {
            FilterReconcileDisposition::NoFiltersRequired
        } else {
            FilterReconcileDisposition::OwnershipOnly
        };
        Ok(SidFilterReconcileReport::from_book(
            sid,
            book_source,
            book_decode_generation,
            FilterDiffReport {
                added: count,
                live_total,
                disposition,
            },
        ))
    }

    /// Wire the narrow route sync tried before the full one; see
    /// [`ScopedRouteSyncHook`].
    #[must_use]
    pub fn with_scoped_route_sync(mut self, hook: ScopedRouteSyncHook) -> Self {
        self.scoped_route_sync = Some(hook);
        self
    }

    /// Route before block for the destination blocks among `adds`. A few new
    /// host pins route just their own addresses; a network pin, a large batch
    /// or an address the narrow plan declined falls back to the full route
    /// pass, which the routes phase of the same tick has usually just run.
    fn sync_routes_before_pins(&self, sid: &str, adds: &[WfpFilterSpec]) {
        let Some(full) = self.route_sync.as_ref() else {
            return;
        };
        let mut pins = adds.iter().filter(|spec| is_destination_block(spec));
        let Some(first) = pins.next() else {
            return;
        };
        if let Some(scoped) = self.scoped_route_sync.as_ref() {
            let pins: Vec<&WfpFilterSpec> = std::iter::once(first).chain(pins).collect();
            let hosts_only = pins.iter().all(|spec| {
                spec.remote_subnet.is_none()
                    && spec.remote_subnet_v6.is_none()
                    && spec.remote_subnet_set.is_empty()
            });
            if hosts_only {
                let mut seen = std::collections::HashSet::new();
                let hosts: Vec<std::net::IpAddr> = pins
                    .iter()
                    .flat_map(|spec| Self::hosts_of(spec))
                    .filter(|ip| seen.insert(*ip))
                    .collect();
                if !hosts.is_empty()
                    && hosts.len() <= SCOPED_ROUTE_SYNC_MAX_HOSTS
                    && scoped(sid, &hosts)
                {
                    return;
                }
            }
        }
        run_route_sync(full);
    }

    /// Refresh one held SID's coverage and adapter-dependent permits atomically.
    /// Unconfirmed sets replay in full; confirmed sets use the ID diff.
    pub fn reconcile_secondary_coverage(&self, sid: &str) -> Result<usize, OrchestratorError> {
        self.reconcile_secondary_coverage_with_source(sid)
            .map(|report| report.filters_added)
    }

    /// Reconcile a held SID and report the book actually used for its plan.
    pub fn reconcile_secondary_coverage_with_source(
        &self,
        sid: &str,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        if self.adds_refused(sid, "leak-guard-coverage") {
            return Ok(SidFilterReconcileReport::skipped(sid));
        }
        let lock = self.apply_lock_for(sid);
        let _apply_guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        // Snapshot the currently-tracked filters; skip SIDs we have not installed.
        let (tracked, replay_required) = {
            let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match g.get(sid) {
                Some(s) => (s.owned_ids(), s.replay_required),
                None => return Ok(SidFilterReconcileReport::skipped(sid)),
            }
        };
        let desired = match self.compute_filters_for_sid(sid, false, None, ComputeIntent::Apply)? {
            ComputedFilterSet::Install(f) => f,
            ComputedFilterSet::NoPolicy {
                book_source,
                book_decode_generation,
            } => {
                let disposition = if !tracked.is_empty() || replay_required {
                    self.withdraw_policy_filters(sid, &tracked, PerSidApplyAuditKind::Updated)?
                } else {
                    FilterReconcileDisposition::NoFiltersRequired
                };
                return Ok(SidFilterReconcileReport::from_book(
                    sid,
                    book_source,
                    book_decode_generation,
                    FilterDiffReport::no_additions(disposition),
                ));
            }
        };
        let book = crate::enforced_addresses::ReadbackBook::new(
            &desired.book_source,
            desired.book_decode_generation,
        );
        let outcome = self.reconcile_to_desired_with_disposition(
            sid,
            tracked,
            desired.filters,
            desired.without_route_policy,
            ReconcileContext {
                book: book.as_ref(),
                audit_note: "LUID-aware permit refresh",
                audit_no_op: false,
            },
        )?;
        Ok(SidFilterReconcileReport::from_book(
            sid,
            desired.book_source,
            desired.book_decode_generation,
            outcome,
        ))
    }

    /// Shared add-before-retire reconciliation; unchanged IDs stay installed.
    /// Returns `(added, live_total)` for incremental and full-apply callers.
    /// `audit_note` names the intent; `audit_no_op` records quiet user applies
    /// while keeping unchanged periodic passes silent.
    #[cfg(test)]
    pub(super) fn reconcile_to_desired(
        &self,
        sid: &str,
        tracked: Vec<WfpFilterId>,
        desired: Vec<WfpFilterSpec>,
        without_route_policy: bool,
        audit_note: &str,
        audit_no_op: bool,
    ) -> Result<(usize, usize), OrchestratorError> {
        self.reconcile_to_desired_with_disposition(
            sid,
            tracked,
            desired,
            without_route_policy,
            ReconcileContext {
                book: None,
                audit_note,
                audit_no_op,
            },
        )
        .map(|report| (report.added, report.live_total))
    }

    fn reconcile_to_desired_with_disposition(
        &self,
        sid: &str,
        tracked: Vec<WfpFilterId>,
        desired: Vec<WfpFilterSpec>,
        without_route_policy: bool,
        context: ReconcileContext<'_>,
    ) -> Result<FilterDiffReport, OrchestratorError> {
        let ReconcileContext {
            book,
            audit_note,
            audit_no_op,
        } = context;
        // Entered before the latch flipped, still running after it. Leave the
        // tracked set exactly as it is: the stop strip deletes by tracked id.
        if self.adds_refused(sid, "reconcile-to-desired") {
            return Ok(FilterDiffReport::no_additions(
                FilterReconcileDisposition::Skipped,
            ));
        }
        let tracked_ids: std::collections::HashSet<u64> = tracked.iter().map(|id| id.raw).collect();
        let replay_required = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(sid)
            .is_some_and(|entry| entry.replay_required);
        let desired_ids: std::collections::HashSet<u64> =
            desired.iter().map(|s| s.id.raw).collect();

        let to_add: Vec<WfpFilterSpec> = desired
            .iter()
            .filter(|s| replay_required || !tracked_ids.contains(&s.id.raw))
            .cloned()
            .collect();
        // Adapter-dependent permits change identity when the LUID changes.
        let to_remove: Vec<WfpFilterId> = tracked
            .iter()
            .copied()
            .filter(|id| !desired_ids.contains(&id.raw))
            .collect();

        if to_add.is_empty() && to_remove.is_empty() {
            let register = crate::enforced_addresses::global_enforced_addresses();
            let book_changed = !register.book_matches(sid, book);
            if book_changed {
                register.forget(sid);
            }
            if without_route_policy {
                register.forget(sid);
                self.publish_withdrawn_route_policy(sid, &desired);
            } else if (book_changed || register.snapshot(sid).is_empty())
                && desired.iter().any(|spec| {
                    spec.action == WfpAction::Permit
                        && spec.user_sid.as_deref() == Some(sid)
                        && (spec.remote_ip.is_some()
                            || !spec.remote_ip_set.is_empty()
                            // A v6-only book has no v4 snapshot, even after
                            // success. Retry on missing or changed book evidence.
                            || (book_changed
                                && (!spec.remote_ip_set_v6.is_empty()
                                    || matches!(spec.remote_subnet_v6, Some((_, 128))))))
                })
            {
                // Retry a failed readback without rewriting the installed set.
                let _filter_state = self
                    .filter_state_lock
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if !self.adds_refused(sid, "reconcile-address-evidence") {
                    self.verify_and_publish_address_evidence(sid, &tracked, &desired, book);
                }
            }
            // Once per run of passes that changed nothing.
            let first_quiet = audit_no_op
                && self
                    .quiet_since_noop
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(sid.to_owned());
            if first_quiet {
                self.emit_noop_audit(
                    sid,
                    PerSidApplyAuditKind::Updated,
                    0,
                    &format!("reconcile: +0 -0 ({audit_note})"),
                );
            }
            return Ok(FilterDiffReport {
                added: 0,
                live_total: tracked.len(),
                disposition: FilterReconcileDisposition::MatchedTrackedIds,
            });
        }

        // A destination pin needs its route before the block can land.
        // DNS must not reuse the previous confirmation during route sync.
        crate::enforced_addresses::global_enforced_addresses().forget(sid);
        self.sync_routes_before_pins(sid, &to_add);

        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if self.adds_refused(sid, "reconcile-apply") {
            return Ok(FilterDiffReport::no_additions(
                FilterReconcileDisposition::Skipped,
            ));
        }
        crate::enforced_addresses::global_enforced_addresses().forget(sid);

        // Add before retiring; a missing guard holds retirement back. Retained
        // permits can defeat the new coverage, so verify them before success.
        // Journal before committing so cleanup can recover partial batches.
        if let Some(ledger) = self.ledger.as_ref() {
            let planned: Vec<WfpFilterId> = to_add.iter().map(|s| s.id).collect();
            ledger.record(&planned);
        }
        let mode = (self.failure_mode)();
        let (replaced, submitted) =
            match self.execute_owned_replacement(sid, &to_add, &to_remove, mode) {
                Ok(o) => o,
                Err(e) => {
                    self.remember_replacement_failure(sid, &tracked, &to_add, &e);
                    let msg = format!("reconcile coverage for {sid}: {e:?}");
                    self.emit_audit(sid, PerSidApplyAuditKind::Failed, 0, &msg);
                    return Err(OrchestratorError::WfpFailed(msg));
                }
            };
        let skipped: std::collections::HashSet<u64> =
            replaced.skipped.iter().map(|s| s.id.raw).collect();
        let installed_ids: Vec<WfpFilterId> = to_add
            .iter()
            .map(|s| s.id)
            .filter(|id| !skipped.contains(&id.raw))
            .collect();
        if replaced.retire_held.is_some()
            && (without_route_policy || self.has_unretired_permit(&to_remove, &[], &replaced))
        {
            let retired: HashSet<u64> = replaced.retired.iter().map(|id| id.raw).collect();
            let mut retained: Vec<WfpFilterId> = tracked
                .iter()
                .copied()
                .filter(|id| !retired.contains(&id.raw))
                .collect();
            let mut have: HashSet<u64> = retained.iter().map(|id| id.raw).collect();
            retained.extend(
                installed_ids
                    .iter()
                    .copied()
                    .filter(|id| have.insert(id.raw)),
            );
            self.retain_filter_tracking(sid, retained);
            return Err(self.retirement_failure(sid));
        }
        if without_route_policy {
            self.publish_withdrawn_route_policy(sid, &desired);
        }
        // Anything not retired stays tracked: a filter nobody tracks is one
        // `cleanup_wfp` cannot delete by id, and a retry of a delete that
        // already happened is idempotent.
        let retirement_held = replaced.retire_held.is_some();
        let removed: Vec<WfpFilterId> = match replaced.retire_held {
            None => replaced.retired,
            Some(RetireHeld::ReplacementSkipped) => {
                tracing::warn!(
                    target: "nrr::per_sid_orchestrator",
                    msg_key = "persid-apply-delete-deferred",
                    sid,
                    deferred = to_remove.len() as u64,
                    "reconcile coverage: deferred delete of superseded filters — a replacement block add was skipped this tick; retry next tick",
                );
                Vec::new()
            }
            Some(RetireHeld::Failed(e)) => {
                tracing::warn!(
                    target: "nrr::per_sid_orchestrator",
                    msg_key = "persid-apply-delete-superseded-failed",
                    sid,
                    deferred = to_remove.len() as u64,
                    error = %e,
                    "reconcile coverage: delete of superseded filters best-effort failed — keeping them tracked so the next tick retries",
                );
                Vec::new()
            }
        };

        // Publish coverage with the committed set so the next pass does not
        // mistake steady traffic for newly enforced destinations.
        let (destinations, secondary_resolved) = Self::coverage_of(&desired);
        let networks = Self::rule_networks_of(sid, &desired);
        self.tear_down_flows_to_new_destinations(
            sid,
            &desired,
            &destinations,
            &networks,
            secondary_resolved,
        );
        if !without_route_policy && replaced.skipped.is_empty() && !retirement_held {
            let expected: Vec<_> = desired.iter().map(|spec| spec.id).collect();
            self.verify_and_publish_address_evidence(sid, &expected, &desired, book);
        }
        let live_total = {
            let removed_ids: std::collections::HashSet<u64> =
                removed.iter().map(|id| id.raw).collect();
            let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let entry = g.entry(sid.to_string()).or_insert_with(|| PerSidFilterSet {
                sid: sid.to_string(),
                installed: Vec::new(),
                uncertain: Vec::new(),
                replay_required: false,
                destinations: Vec::new(),
                secondary_resolved: false,
                networks: Vec::new(),
            });
            entry.destinations = destinations;
            entry.networks = networks;
            entry.secondary_resolved = secondary_resolved;
            entry.replay_required = replay_required && !replaced.skipped.is_empty();
            let mut remaining: Vec<WfpFilterId> = tracked
                .iter()
                .copied()
                .filter(|id| !removed_ids.contains(&id.raw))
                .collect();
            let mut have: std::collections::HashSet<u64> =
                remaining.iter().map(|id| id.raw).collect();
            for id in installed_ids.iter().copied() {
                if have.insert(id.raw) {
                    remaining.push(id);
                }
            }
            (entry.installed, entry.uncertain) = remaining
                .into_iter()
                .partition(|id| !replay_required || !skipped.contains(&id.raw));
            entry.installed.len()
        };

        let added = installed_ids.len();
        let removed_count = removed.len();
        self.emit_audit(
            sid,
            PerSidApplyAuditKind::Updated,
            added as u32,
            &format!("reconcile: +{added} -{removed_count} ({audit_note})"),
        );
        Ok(FilterDiffReport {
            added,
            live_total,
            disposition: if submitted {
                FilterReconcileDisposition::Submitted {
                    skipped_filters: replaced.skipped.len(),
                    retirement_held,
                }
            } else {
                FilterReconcileDisposition::OwnershipOnly
            },
        })
    }

    /// Remove every filter the orchestrator previously installed for
    /// `sid`. Idempotent on unknown SIDs.
    pub fn remove_for_sid(&self, sid: &str) -> Result<usize, OrchestratorError> {
        if sid.is_empty() {
            return Err(OrchestratorError::EmptySid);
        }
        let _writer = self.begin_filter_write()?;
        let lock = self.apply_lock_for(sid);
        let _apply_guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        self.remove_for_sid_locked(sid).map(|(count, _)| count)
    }

    /// [`Self::remove_for_sid`] for a caller already holding the SID's apply
    /// lock. The lock is not reentrant: taking it again from inside a recompile
    /// wedged the SID for good.
    fn remove_for_sid_locked(
        &self,
        sid: &str,
    ) -> Result<(usize, FilterReconcileDisposition), OrchestratorError> {
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        crate::enforced_addresses::global_enforced_addresses().forget(sid);
        // A failed delete still owes its keys to retry and cleanup.
        let installed: Vec<WfpFilterId> = {
            let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.get(sid)
                .map(PerSidFilterSet::owned_ids)
                .unwrap_or_default()
        };
        let count = installed.len();
        let mut disposition = FilterReconcileDisposition::NoFiltersRequired;
        if count > 0 {
            let actions: Vec<WfpFilterAction> = self
                .unshared_filter_ids(sid, &installed)
                .into_iter()
                .map(WfpFilterAction::DeleteFilter)
                .collect();
            disposition = if actions.is_empty() {
                FilterReconcileDisposition::OwnershipOnly
            } else {
                FilterReconcileDisposition::Withdrawn
            };
            if let Err(e) = self.session.execute_wfp_plan(&actions) {
                self.remember_uncertain_filters(sid, &installed, &[]);
                let msg = format!("remove for {sid}: {e:?}");
                self.emit_audit(sid, PerSidApplyAuditKind::Failed, count as u32, &msg);
                return Err(OrchestratorError::WfpFailed(msg));
            }
        }
        // Only now is the SID genuinely un-enforced: drop the record and every
        // per-SID latch that describes a posture which no longer exists. The
        // block-id registry has to go too, or the drop learner keeps
        // role-verifying against ids that are gone.
        self.forget_sid_state(sid);
        if count == 0 {
            return Ok((0, disposition));
        }
        self.emit_audit(sid, PerSidApplyAuditKind::Withdrawn, count as u32, "ok");
        Ok((count, disposition))
    }

    /// Strip owned keys before sweeping enumerated orphans. Keep tracking and
    /// the crash ledger until both passes acknowledge completion.
    pub fn cleanup_wfp(&self) -> Result<usize, OrchestratorError> {
        let _writer = self
            .enforcement_writes
            .ordinary_within(Duration::ZERO)
            .map_err(|error| OrchestratorError::WfpFailed(error.to_string()))?;
        // A stop that came before the engine answered still owes the machine
        // the strip: one more attempt, bounded by the caller's deadline.
        if !self.session.is_open() {
            self.session.ensure_open().map_err(|e| {
                OrchestratorError::WfpFailed(format!("filtering engine never opened: {e}"))
            })?;
        }
        let locks = self.every_apply_lock();
        let _held: Vec<std::sync::MutexGuard<'_, ()>> = locks
            .iter()
            .map(|l| l.lock().unwrap_or_else(|p| p.into_inner()))
            .collect();
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // (1) This session's known filters and a dead instance's inherited
        // ones, by id: the enumerate below can under-report.
        let inherited = self
            .pending_orphans
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .cloned()
            .unwrap_or_default();
        let tracked: Vec<WfpFilterId> = {
            let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            for entry in g.values_mut() {
                entry.replay_required = true;
                crate::enforced_addresses::global_enforced_addresses().forget(&entry.sid);
            }
            g.values().flat_map(PerSidFilterSet::owned_ids).collect()
        };
        let tracked_deleted = tracked.len();
        let by_id: Vec<WfpFilterAction> = tracked
            .into_iter()
            .chain(inherited.into_iter().map(|raw| WfpFilterId { raw }))
            .map(WfpFilterAction::DeleteFilter)
            .collect();
        let mut by_id_error = None;
        if !by_id.is_empty() {
            // Delete-missing is idempotent (FWP_E_FILTER_NOT_FOUND → ok).
            if let Err(e) = self.session.execute_wfp_plan(&by_id) {
                tracing::warn!(
                    target: "nrr::per_sid_orchestrator",
                    msg_key = "persid-apply-cleanup-delete-failed",
                    error = %e,
                    "cleanup_wfp: delete-by-tracked-id best-effort failed",
                );
                by_id_error = Some(e);
            }
        }
        // (2) Enumerate-sweep for untracked orphans.
        let swept = self
            .session
            .cleanup_all()
            .map_err(|e| OrchestratorError::WfpFailed(format!("cleanup_all: {e:?}")))?;
        if let Some(error) = by_id_error {
            return Err(OrchestratorError::WfpFailed(format!(
                "cleanup by tracked id remains unconfirmed: {error:?}"
            )));
        }
        *self
            .pending_orphans
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        // Every per-SID record describes filters that no longer exist. Dropping
        // them one SID at a time keeps this in step with `remove_for_sid` —
        // including the block-id registry, which otherwise kept role-verifying
        // drops against ids the strip just deleted, and the posture-log
        // throttle, which would have read a post-cleanup re-arm as a steady
        // state and logged it at debug.
        let known: Vec<String> = {
            let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.keys().cloned().collect()
        };
        for sid in &known {
            self.forget_sid_state(sid);
        }
        // Anything the loop above did not cover (a latch left from a SID whose
        // record was already gone).
        self.state.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.block_all_flush_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.outage_hold_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        if let Some(status) = self.block_all_posture_status.as_ref() {
            status.set_outage(false);
        }
        self.fail_closed_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        // Filters are gone; drop the on-disk ledger so the next start has no
        // orphans to reap.
        if let Some(ledger) = self.ledger.as_ref() {
            ledger.clear();
        }
        tracing::info!(
            target: "nrr::per_sid_orchestrator",
            msg_key = "persid-apply-cleanup-stripped",
            tracked_deleted,
            swept,
            "cleanup_wfp: stripped all NRR WFP filters (tracked ids + enumerated sweep)",
        );
        Ok(tracked_deleted + swept)
    }

    /// Every SID's apply lock, in name order: taken together, a transaction in
    /// flight commits first, and nothing holds one of these while waiting on
    /// another, so the order cannot deadlock.
    fn every_apply_lock(&self) -> Vec<Arc<Mutex<()>>> {
        let g = self.apply_locks.lock().unwrap_or_else(|p| p.into_inner());
        let mut named: Vec<(&String, &Arc<Mutex<()>>)> = g.iter().collect();
        named.sort_by(|a, b| a.0.cmp(b.0));
        named.into_iter().map(|(_, l)| Arc::clone(l)).collect()
    }

    /// Strip blocks for persist-stop, keeping permits. Ownership records stay
    /// available to cleanup and require replay before later enforcement.
    pub fn cleanup_wfp_blocks_only(&self) -> Result<usize, OrchestratorError> {
        let _writer = self
            .enforcement_writes
            .ordinary_within(Duration::ZERO)
            .map_err(|error| OrchestratorError::WfpFailed(error.to_string()))?;
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for entry in self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values_mut()
        {
            entry.replay_required = true;
            crate::enforced_addresses::global_enforced_addresses().forget(&entry.sid);
        }
        self.session
            .cleanup_blocks_only()
            .map_err(|e| OrchestratorError::WfpFailed(format!("cleanup_blocks_only: {e:?}")))
    }

    /// Keep a dead instance's filters in force until the first pass has
    /// re-derived every present user's set: with leak protection on, a strip
    /// before that pass is a leak for the whole boot. The inherited ids stay in
    /// the ledger until they are settled, so a stop before then loses none;
    /// [`Self::adopt_orphans_after_pass`] settles what the pass did not claim.
    pub fn defer_orphans_to_first_pass(&self) {
        let Ok(_writer) = self.begin_filter_write() else {
            return;
        };
        let inherited = self.ledger.as_ref().map(|l| l.read()).unwrap_or_default();
        tracing::info!(
            target: "nrr::per_sid_orchestrator",
            msg_key = "persid-apply-orphans-deferred",
            inherited = inherited.len() as u64,
            "startup: a previous instance's filters stay in force until the first pass adopts them",
        );
        *self
            .pending_orphans
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(inherited);
    }

    /// Delete the deferred inherited filters by id now, for a start that may
    /// lift them at once before any pass is wired. Returns how many ids went.
    pub fn strip_inherited_now(&self) -> usize {
        let Ok(_writer) = self.begin_filter_write() else {
            return 0;
        };
        if self.engine_pending("orphan-reap") {
            return 0;
        }
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(inherited) = self
            .pending_orphans
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        else {
            return 0;
        };
        if inherited.is_empty() {
            return 0;
        }
        let actions: Vec<WfpFilterAction> = inherited
            .iter()
            .map(|raw| WfpFilterAction::DeleteFilter(WfpFilterId { raw: *raw }))
            .collect();
        if let Err(e) = self.session.execute_wfp_plan(&actions) {
            tracing::warn!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-cleanup-orphans-failed",
                error = %e,
                "startup: delete of the previous instance's filters by id failed; the first pass settles them",
            );
            *self
                .pending_orphans
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(inherited);
            return 0;
        }
        self.rewrite_ledger_to_tracked();
        // "Cleared", not "reaped N": after a reboot every id is already gone.
        tracing::info!(
            target: "nrr::per_sid_orchestrator",
            msg_key = "persid-apply-cleanup-orphans-cleared",
            ledger_ids = inherited.len() as u64,
            "startup: cleared the previous instance's filter ledger (ids already gone after a reboot are a no-op)",
        );
        inherited.len()
    }

    fn tracked_raw_ids(&self) -> std::collections::BTreeSet<u64> {
        let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        g.values()
            .flat_map(|s| s.installed.iter().chain(&s.uncertain).map(|id| id.raw))
            .collect()
    }

    fn rewrite_ledger_to_tracked(&self) {
        if let Some(ledger) = self.ledger.as_ref() {
            let tracked: Vec<u64> = self.tracked_raw_ids().into_iter().collect();
            ledger.rewrite(&tracked);
        }
    }

    /// Delete every filter of ours the pass did not claim: the inherited ids
    /// no SID tracks, and anything else under our provider no SID tracks (the
    /// enumerate covers what the ledger missed, the ledger what the enumerate
    /// under-reports). Every SID's apply lock is held, so a filter a tick adds
    /// meanwhile is never taken for an orphan. Returns `None` when nothing was
    /// deferred.
    pub fn adopt_orphans_after_pass(&self) -> Option<usize> {
        let _writer = self.begin_filter_write().ok()?;
        let locks = self.every_apply_lock();
        let _held: Vec<std::sync::MutexGuard<'_, ()>> = locks
            .iter()
            .map(|l| l.lock().unwrap_or_else(|p| p.into_inner()))
            .collect();
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let inherited = self
            .pending_orphans
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()?;
        let tracked = self.tracked_raw_ids();
        let mut doomed: Vec<u64> = inherited
            .into_iter()
            .filter(|raw| !tracked.contains(raw))
            .collect();
        match self.session.enumerate_our_filters() {
            Ok(records) => {
                for record in records {
                    let raw = record.id.raw;
                    if !tracked.contains(&raw) && !doomed.contains(&raw) {
                        doomed.push(raw);
                    }
                }
            }
            Err(e) => tracing::warn!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-orphans-enumerate-failed",
                error = %e,
                "adoption: enumerate failed; only the ledger's ids are settled",
            ),
        }
        if doomed.is_empty() {
            self.rewrite_ledger_to_tracked();
            return Some(0);
        }
        let actions: Vec<WfpFilterAction> = doomed
            .iter()
            .map(|raw| WfpFilterAction::DeleteFilter(WfpFilterId { raw: *raw }))
            .collect();
        match self.session.execute_wfp_plan(&actions) {
            Ok(_) => {
                self.rewrite_ledger_to_tracked();
                tracing::info!(
                    target: "nrr::per_sid_orchestrator",
                    msg_key = "persid-apply-orphans-adopted",
                    removed = doomed.len() as u64,
                    "first pass done: a previous instance's filters nobody claimed are gone",
                )
            }
            // The unclaimed ids stay in the ledger for the next start.
            Err(e) => tracing::warn!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-orphans-adopt-failed",
                error = %e,
                "adoption: delete of unclaimed filters best-effort failed",
            ),
        }
        Some(doomed.len())
    }

    /// Recompile the filter set for `sid` after a policy/rules change. Called
    /// when a user submits `RoutePolicyUpdate` so their new bindings take
    /// effect immediately.
    ///
    /// Reuses the add-before-retire diff for a tracked SID and the install
    /// path otherwise. Removing the policy withdraws its tracked filters.
    pub fn recompile_for_sid(&self, sid: &str) -> Result<usize, OrchestratorError> {
        self.recompile_for_sid_observed(sid)
            .map(|report| report.live_total)
    }

    /// Recompile with the observed source of the book used to build filters.
    pub fn recompile_for_sid_observed(
        &self,
        sid: &str,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        self.settle_if_untracked(sid)?;
        let lock = self.apply_lock_for(sid);
        let _apply_guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        self.recompile_for_sid_impl(sid, None)
    }

    /// Whether `sid` holds a filter set (an empty one counts).
    fn is_tracked(&self, sid: &str) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(sid)
    }

    /// A recompile of a user holding no set is an install, and whether that
    /// user should hold one is the decider's call, not the recompile's: a
    /// replan racing a tray exit used to put the departed user's set back.
    /// With a decider wired, settle membership first; the recompile then
    /// finds the set installed (or still rightly absent).
    fn settle_if_untracked(&self, sid: &str) -> Result<(), OrchestratorError> {
        if self.enforced_sids.is_none() || self.is_tracked(sid) {
            return Ok(());
        }
        self.settle().map(|_| ())
    }

    /// Full recompile with the rules supplied by the caller instead of a
    /// storage read. The activation coordinator dispatches apply BEFORE
    /// committing the active-revision pointer (all-or-nothing: revert must
    /// stay possible), so a storage read at activation time would still see
    /// the previous revision — applying "no-active-rules" at the exact
    /// activation moment and leaving the new rules to reach WFP only via the
    /// next 30 s safety tick. Window-free like [`Self::recompile_for_sid`].
    pub fn recompile_for_sid_with_rules(
        &self,
        sid: &str,
        rules: &ActiveRulesSnapshot,
    ) -> Result<usize, OrchestratorError> {
        self.recompile_for_sid_with_rules_observed(sid, rules)
            .map(|report| report.live_total)
    }

    /// Recompile using the caller's snapshot, which has no source from storage.
    pub fn recompile_for_sid_with_rules_observed(
        &self,
        sid: &str,
        rules: &ActiveRulesSnapshot,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        self.recompile_for_sid_with_override_observed(sid, RulesOverride::Supplied(rules))
    }

    pub(crate) fn recompile_for_sid_with_sourced_rules_observed(
        &self,
        sid: &str,
        rules: &SourcedRulesSnapshot,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        self.recompile_for_sid_with_override_observed(sid, RulesOverride::Sourced(rules))
    }

    fn recompile_for_sid_with_override_observed(
        &self,
        sid: &str,
        rules: RulesOverride<'_>,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        self.settle_if_untracked(sid)?;
        let lock = self.apply_lock_for(sid);
        let _apply_guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        let outcome = self.recompile_for_sid_impl(sid, Some(rules));
        self.flush_os_dns_after_rule_change(sid);
        outcome
    }

    /// Flush the OS resolver cache after the rule set changed.
    ///
    /// A host that becomes a rule host was, a moment ago, an ordinary host —
    /// and every cache on the machine still holds the REAL address it was
    /// answered with. The new rule pins those addresses to the additional
    /// route, so until something forces a re-query the application keeps
    /// dialling an address that is now pinned and gets nothing: a pin with no
    /// working path, which reads as "I added the rule and it broke the site".
    /// Flushing here is what makes the next lookup reach our resolver and come
    /// back as a virtual address (or, with fake-IP off, as an address that is
    /// routed rather than blocked).
    ///
    /// Best-effort and cheap: one call per activation, not per reconcile.
    fn flush_os_dns_after_rule_change(&self, sid: &str) {
        match self.dns_cache_control.flush_resolver_cache() {
            Ok(()) => tracing::info!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-dns-flush-ok",
                sid,
                "flushed OS DNS resolver cache after a rule change — hosts that just became rule hosts re-query instead of dialling the address they were answered with before",
            ),
            Err(e) => tracing::warn!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-dns-flush-failed",
                sid,
                error = %e,
                "could not flush the OS DNS resolver cache after a rule change",
            ),
        }
    }

    fn recompile_for_sid_impl(
        &self,
        sid: &str,
        rules_override: Option<RulesOverride<'_>>,
    ) -> Result<SidFilterReconcileReport, OrchestratorError> {
        if sid.is_empty() {
            return Err(OrchestratorError::EmptySid);
        }
        let tracked: Option<Vec<WfpFilterId>> = {
            let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.get(sid).map(PerSidFilterSet::owned_ids)
        };
        // Never installed → nothing is up, so plain install opens no window.
        // Under a decider the install is the decider's alone: the settle that
        // ran before this lock did not name the user, or they left since.
        let Some(tracked) = tracked else {
            if self.enforced_sids.is_some() {
                tracing::info!(
                    target: "nrr::per_sid_orchestrator",
                    msg_key = "persid-apply-recompile-not-enforced",
                    sid,
                    "recompile asked for a user who holds no filter set and is not enforced right now — nothing installed",
                );
                return Ok(SidFilterReconcileReport::skipped(sid));
            }
            return self.install_for_sid_with(sid, rules_override);
        };
        match self.compute_filters_for_sid(sid, true, rules_override, ComputeIntent::Apply)? {
            // Policy gone → a real teardown; the full-replace path re-records
            // the empty state and emits the same audits as before.
            ComputedFilterSet::NoPolicy {
                book_source,
                book_decode_generation,
            } => {
                let (_, disposition) = self.remove_for_sid_locked(sid)?;
                SidFilterReconcileReport::from_book(
                    sid,
                    book_source.clone(),
                    book_decode_generation,
                    FilterDiffReport::no_additions(disposition),
                )
                .log_observation("recompile-withdraw");
                let mut report = self.install_for_sid_with(sid, rules_override)?;
                report.prior_withdrawal = Some(Box::new(FilterWithdrawalObservation {
                    book_source,
                    book_decode_generation,
                    disposition,
                }));
                Ok(report)
            }
            ComputedFilterSet::Install(desired) => {
                let book = crate::enforced_addresses::ReadbackBook::new(
                    &desired.book_source,
                    desired.book_decode_generation,
                );
                let report = self.reconcile_to_desired_with_disposition(
                    sid,
                    tracked,
                    desired.filters,
                    desired.without_route_policy,
                    ReconcileContext {
                        book: book.as_ref(),
                        audit_note: "window-free recompile",
                        audit_no_op: true,
                    },
                )?;
                Ok(SidFilterReconcileReport::from_book(
                    sid,
                    desired.book_source,
                    desired.book_decode_generation,
                    report,
                ))
            }
        }
    }

    fn emit_audit(&self, sid: &str, kind: PerSidApplyAuditKind, filter_count: u32, message: &str) {
        self.quiet_since_noop
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        self.emit_noop_audit(sid, kind, filter_count, message);
    }

    /// [`Self::emit_audit`] for a pass that changed nothing: it leaves the
    /// user marked as quiet.
    fn emit_noop_audit(
        &self,
        sid: &str,
        kind: PerSidApplyAuditKind,
        filter_count: u32,
        message: &str,
    ) {
        self.audit.emit(PerSidApplyAuditRecord {
            sid: sid.to_string(),
            kind,
            filter_count,
            message: message.to_string(),
        });
    }

    /// Reconcile orchestrator state with the active set. Called by the
    /// `ActiveSidRegistry` membership-change listener.
    /// - SIDs in `snapshot` but not yet installed → `install_for_sid`.
    /// - SIDs installed but not in `snapshot` → `remove_for_sid`.
    /// - SIDs in both → unchanged.
    ///
    /// One user's failure never stalls the others: every SID is visited, the
    /// first error comes back after the full pass, and what applied stays.
    pub fn reconcile(&self, snapshot: &[String]) -> Result<(), OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        let _membership = self
            .membership_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.reconcile_locked(snapshot)
    }

    /// The first membership pass before the service reports readiness.
    pub fn settle_at_start(&self) -> Result<(), OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        let _membership = self
            .membership_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.reconcile_membership(&self.decide_membership()?, true)
    }

    /// Bring the set of enforced users to what the decider says right now.
    ///
    /// The one entry point for every writer that changes membership: the pass,
    /// a tray connect or exit, a pause or resume. The decider is consulted
    /// UNDER the membership lock, so two of them cannot act on two different
    /// ideas of who is signed in — whichever runs second sees the newer state.
    /// Returns the users decided on. An unknown answer touches nothing.
    pub fn settle(&self) -> Result<Vec<String>, OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        let _membership = self
            .membership_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let want = self.decide_membership()?;
        self.reconcile_locked(&want)?;
        Ok(want)
    }

    /// [`Self::settle`], then recompile every set still held — for a change
    /// that alters what each set contains (a fake-IP stack transition) and
    /// must not, on its way, put back a set the decider has just withdrawn.
    pub fn settle_and_recompile(&self) -> Result<(), OrchestratorError> {
        let _writer = self.begin_filter_write()?;
        let _membership = self
            .membership_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let want = self.decide_membership()?;
        self.reconcile_locked(&want)?;
        let mut first_err = None;
        for sid in self.installed_sids() {
            let lock = self.apply_lock_for(&sid);
            let _apply_guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Err(e) = self.recompile_for_sid_impl(&sid, None) {
                tracing::error!(
                    target: "nrr::per_sid_orchestrator",
                    msg_key = "persid-apply-settle-recompile-failed",
                    sid = %sid,
                    error = %e,
                    "recompile after membership settle failed",
                );
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn decide_membership(&self) -> Result<Vec<String>, OrchestratorError> {
        let Some(decider) = self.enforced_sids.as_ref() else {
            // Without a decider the installed set is the answer: nothing to do.
            return Ok(self.installed_sids());
        };
        decider().map_err(|reason| {
            tracing::error!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-membership-unknown",
                error = %reason,
                "who holds a filter set could not be decided — leaving every set as it is",
            );
            OrchestratorError::MembershipUnknown(reason)
        })
    }

    fn reconcile_locked(&self, snapshot: &[String]) -> Result<(), OrchestratorError> {
        self.reconcile_membership(snapshot, false)
    }

    fn reconcile_membership(
        &self,
        snapshot: &[String],
        startup: bool,
    ) -> Result<(), OrchestratorError> {
        // Before the adoption below: an inherited set is settled only by a pass
        // that really ran.
        if self.engine_pending("reconcile") {
            if startup {
                return Err(OrchestratorError::WfpFailed(
                    "engine not ready at startup".into(),
                ));
            }
            return Ok(());
        }
        let want: std::collections::BTreeSet<String> = snapshot.iter().cloned().collect();
        let have: std::collections::BTreeSet<String> = {
            let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.keys().cloned().collect()
        };
        let mut fresh = std::collections::BTreeSet::new();
        // A user whose book or policy does not read (a persistent failure) must
        // not keep the next one unprotected or a departed one's set in the
        // engine: the pass visits every SID and reports the first failure after.
        let mut first_err: Option<OrchestratorError> = None;
        let mut note = |sid: &str, stage: &'static str, e: OrchestratorError| {
            tracing::error!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-reconcile-sid-failed",
                sid = %sid,
                stage,
                error = %e,
                "membership pass: one user failed; the others are still visited",
            );
            if first_err.is_none() {
                first_err = Some(e);
            }
        };
        let checked = |report: SidFilterReconcileReport| {
            if startup
                && matches!(
                    report.disposition,
                    FilterReconcileDisposition::Skipped
                        | FilterReconcileDisposition::Submitted {
                            skipped_filters: 1..,
                            ..
                        }
                        | FilterReconcileDisposition::Submitted {
                            retirement_held: true,
                            ..
                        }
                )
            {
                return Err(OrchestratorError::WfpFailed(
                    "incomplete startup filter transaction".into(),
                ));
            }
            Ok(report)
        };
        for sid in want.difference(&have) {
            match self.install_for_sid_observed(sid).and_then(checked) {
                Ok(report) => {
                    report.log_observation("membership-install");
                    fresh.insert(sid.clone());
                }
                Err(e) => note(sid, "install", e),
            }
        }
        for sid in have.difference(&want) {
            if let Err(e) = self.remove_for_sid(sid) {
                note(sid, "remove", e);
            }
        }
        for sid in have.intersection(&want) {
            let replay_required = self
                .state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(sid)
                .is_some_and(|entry| entry.replay_required);
            if replay_required || startup {
                if let Err(error) = self
                    .reconcile_secondary_coverage_with_source(sid)
                    .and_then(checked)
                {
                    note(sid, "recover", error);
                }
            }
        }
        let outcome = self.follow_route_table_owner(&fresh);
        // A failed or empty membership pass cannot replace inherited guards.
        if !want.is_empty() && outcome.is_ok() && first_err.is_none() {
            if startup {
                self.confirm_startup_filters()?;
            }
            self.adopt_orphans_after_pass();
        }
        outcome.and(first_err.map_or(Ok(()), Err))
    }

    /// Before retiring inherited guards, require the acknowledged keys in
    /// one complete snapshot. This verifies presence, not a packet verdict.
    fn confirm_startup_filters(&self) -> Result<(), OrchestratorError> {
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if (self.teardown_gate)() || !self.engine_open() {
            return Err(OrchestratorError::WfpFailed("startup interrupted".into()));
        }
        let mut expected = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if state
                .values()
                .any(|entry| entry.replay_required || !entry.uncertain.is_empty())
            {
                return Err(OrchestratorError::WfpFailed(
                    "startup commit not confirmed".into(),
                ));
            }
            state
                .values()
                .flat_map(|entry| entry.installed.iter().map(|id| id.raw))
                .collect::<HashSet<_>>()
        };
        if expected.is_empty() {
            return Ok(());
        }
        let live = self
            .session
            .enumerate_our_filters_complete()
            .map_err(|error| OrchestratorError::WfpFailed(error.to_string()))?;
        for record in live {
            expected.remove(&record.id.raw);
        }
        if !expected.is_empty() {
            return Err(OrchestratorError::WfpFailed(
                "startup filters missing on readback".into(),
            ));
        }
        Ok(())
    }

    fn withdraw_policy_filters(
        &self,
        sid: &str,
        previous: &[WfpFilterId],
        kind: PerSidApplyAuditKind,
    ) -> Result<FilterReconcileDisposition, OrchestratorError> {
        let _filter_state = self
            .filter_state_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        crate::enforced_addresses::global_enforced_addresses().forget(sid);
        let submitted = self.delete_superseded_filters(sid, previous, &[])?;
        self.publish_withdrawn_route_policy(sid, &[]);
        self.upsert_state(sid, Vec::new());
        self.emit_audit(sid, kind, 0, "no-policy");
        Ok(if submitted {
            FilterReconcileDisposition::Withdrawn
        } else if previous.is_empty() {
            FilterReconcileDisposition::NoFiltersRequired
        } else {
            FilterReconcileDisposition::OwnershipOnly
        })
    }

    /// Release obsolete ownership references, physically deleting only keys
    /// no other SID still holds. A failure keeps every candidate retryable.
    fn delete_superseded_filters(
        &self,
        sid: &str,
        previous: &[WfpFilterId],
        kept: &[WfpFilterId],
    ) -> Result<bool, OrchestratorError> {
        let kept_ids: std::collections::HashSet<u64> = kept.iter().map(|id| id.raw).collect();
        let superseded: Vec<WfpFilterId> = previous
            .iter()
            .copied()
            .filter(|id| !kept_ids.contains(&id.raw))
            .collect();
        if superseded.is_empty() {
            return Ok(false);
        }
        let actions: Vec<WfpFilterAction> = self
            .unshared_filter_ids(sid, &superseded)
            .iter()
            .copied()
            .map(WfpFilterAction::DeleteFilter)
            .collect();
        match self.session.execute_wfp_plan(&actions) {
            Ok(_) => tracing::info!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-install-removed-superseded",
                sid,
                removed = superseded.len() as u64,
                "install: removed filters the new set supersedes",
            ),
            Err(e) => {
                self.remember_uncertain_filters(sid, previous, &[]);
                let message = format!("withdraw policy for {sid}: {e:?}");
                self.emit_audit(sid, PerSidApplyAuditKind::Failed, 0, &message);
                return Err(OrchestratorError::WfpFailed(message));
            }
        }
        Ok(!actions.is_empty())
    }

    /// Log an install's retire pass and return what the SID now carries: the
    /// filters just installed plus every previous one the pass did not retire,
    /// which is still in the engine.
    fn tracked_after_install(
        &self,
        sid: &str,
        previous: &[WfpFilterId],
        installed: &[WfpFilterId],
        outcome: &WfpReplaceOutcome,
    ) -> Vec<WfpFilterId> {
        let retired: HashSet<u64> = outcome.retired.iter().map(|id| id.raw).collect();
        let mut tracked = installed.to_vec();
        let mut have: HashSet<u64> = installed.iter().map(|id| id.raw).collect();
        for id in previous {
            if !retired.contains(&id.raw) && have.insert(id.raw) {
                tracked.push(*id);
            }
        }
        let kept = (tracked.len() - installed.len()) as u64;
        match &outcome.retire_held {
            None if !retired.is_empty() => tracing::info!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-install-removed-superseded",
                sid,
                removed = retired.len() as u64,
                "install: removed filters the new set supersedes",
            ),
            None => {}
            Some(RetireHeld::ReplacementSkipped) => tracing::warn!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-delete-deferred",
                sid,
                deferred = kept,
                "install: deferred delete of superseded filters — a replacement block add was skipped",
            ),
            Some(RetireHeld::Failed(e)) => tracing::warn!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-delete-superseded-install-failed",
                sid,
                superseded = kept,
                error = %e,
                "install: delete of superseded filters failed — kept tracked",
            ),
        }
        tracked
    }

    /// A retained block is conservative over-coverage; a retained permit can
    /// defeat the new policy. Only inspect this SID's obsolete tracked IDs.
    /// If enumeration fails, the absence of such a permit is unverified.
    fn has_unretired_permit(
        &self,
        previous: &[WfpFilterId],
        installed: &[WfpFilterId],
        outcome: &WfpReplaceOutcome,
    ) -> bool {
        let kept: HashSet<u64> = installed
            .iter()
            .chain(outcome.retired.iter())
            .map(|id| id.raw)
            .collect();
        let obsolete: HashSet<u64> = previous
            .iter()
            .filter(|id| !kept.contains(&id.raw))
            .map(|id| id.raw)
            .collect();
        if obsolete.is_empty() {
            return false;
        }
        match self.session.enumerate_our_filters() {
            Ok(live) => live.iter().any(|record| {
                obsolete.contains(&record.id.raw) && record.action == WfpAction::Permit
            }),
            Err(_) => true,
        }
    }

    /// Keep committed guards and stale IDs reachable by retry and teardown,
    /// without publishing the desired coverage as successfully enforced.
    fn retain_filter_tracking(&self, sid: &str, installed: Vec<WfpFilterId>) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = state.get_mut(sid) {
            entry.installed = installed;
        } else {
            state.insert(
                sid.to_string(),
                PerSidFilterSet {
                    sid: sid.to_string(),
                    installed,
                    uncertain: Vec::new(),
                    replay_required: false,
                    destinations: Vec::new(),
                    secondary_resolved: false,
                    networks: Vec::new(),
                },
            );
        }
    }

    fn remember_replacement_failure(
        &self,
        sid: &str,
        previous: &[WfpFilterId],
        attempted: &[WfpFilterSpec],
        error: &WfpReplaceError,
    ) {
        match error {
            WfpReplaceError::CommitUnconfirmed(_) => {
                self.remember_uncertain_filters(sid, previous, attempted);
            }
            WfpReplaceError::BeforeCommit(_) => {
                // Abort is best effort: an unchanged desired set must still
                // test whether the session can accept another transaction.
                if let Some(entry) = self
                    .state
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get_mut(sid)
                {
                    entry.replay_required = true;
                }
            }
        }
    }

    /// Keep unconfirmed keys owned without adding them to the installed snapshot.
    fn remember_uncertain_filters(
        &self,
        sid: &str,
        previous: &[WfpFilterId],
        attempted: &[WfpFilterSpec],
    ) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = state
            .entry(sid.to_string())
            .or_insert_with(|| PerSidFilterSet {
                sid: sid.to_string(),
                ..PerSidFilterSet::default()
            });
        let mut have: HashSet<u64> = entry
            .installed
            .iter()
            .chain(&entry.uncertain)
            .map(|id| id.raw)
            .collect();
        for id in previous
            .iter()
            .copied()
            .chain(attempted.iter().map(|spec| spec.id))
        {
            if have.insert(id.raw) {
                entry.uncertain.push(id);
            }
        }
        entry.replay_required = true;
    }

    /// Caller holds `filter_state_lock` through mutation and state publication.
    fn unshared_filter_ids(&self, sid: &str, ids: &[WfpFilterId]) -> Vec<WfpFilterId> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let held_elsewhere: HashSet<u64> = state
            .iter()
            .filter(|(owner, _)| owner.as_str() != sid)
            .flat_map(|(_, entry)| {
                entry
                    .installed
                    .iter()
                    .chain(&entry.uncertain)
                    .map(|id| id.raw)
            })
            .collect();
        ids.iter()
            .copied()
            .filter(|id| !held_elsewhere.contains(&id.raw))
            .collect()
    }

    fn execute_owned_replacement(
        &self,
        sid: &str,
        adds: &[WfpFilterSpec],
        retire: &[WfpFilterId],
        mode: FilterFailureMode,
    ) -> Result<(WfpReplaceOutcome, bool), WfpReplaceError> {
        let adding: HashSet<u64> = adds.iter().map(|spec| spec.id.raw).collect();
        let retired: Vec<WfpFilterId> = retire
            .iter()
            .copied()
            .filter(|id| !adding.contains(&id.raw))
            .collect();
        let physical = self.unshared_filter_ids(sid, &retired);
        // The session does not start a transaction when both lists are empty.
        let submitted = !adds.is_empty() || !physical.is_empty();
        let mut outcome = self.session.execute_replacement(adds, &physical, mode)?;
        if outcome.retire_held.is_none() {
            // Other owners retain the physical key; this owner's reference goes.
            outcome.retired = retired;
        }
        Ok((outcome, submitted))
    }

    fn retirement_failure(&self, sid: &str) -> OrchestratorError {
        let message = format!(
            "apply for {sid}: obsolete filters could not be retired or verified; enforcement remains incomplete"
        );
        self.emit_audit(sid, PerSidApplyAuditKind::Failed, 0, &message);
        OrchestratorError::WfpFailed(message)
    }

    pub(super) fn upsert_state(&self, sid: &str, installed: Vec<WfpFilterId>) {
        // No destinations, so nothing to sweep either way.
        self.upsert_state_with_destinations(sid, installed, Vec::new(), Vec::new(), false);
    }

    /// Publish exact IPv4 permits read back for this SID. This is a sampled
    /// filter membership check used to avoid redundant DNS reconciliation.
    ///
    /// Permits only: [`Self::coverage_of`] names every address the set touches,
    /// blocks included — the DoH lockdown alone names ~85 — and answering a
    /// client with a blocked address is the opposite of the question being
    /// asked here.
    // `pub(super)` because the impl and its tests are now separate files.
    pub(super) fn publish_enforced_addresses(
        ticket: crate::enforced_addresses::ReadbackTicket,
        filters: &[WfpFilterRecord],
    ) {
        let sid = ticket.sid();
        let permitted = filters
            .iter()
            .filter(|record| {
                record.action == WfpAction::Permit && record.user_sid.as_deref() == Some(sid)
            })
            .flat_map(|record| {
                record
                    .remote_ip
                    .into_iter()
                    .chain(record.remote_ip_set.iter().copied())
            })
            .collect::<Vec<_>>();
        let verified = managed_dns::paired_hosts(sid, filters);
        crate::enforced_addresses::global_enforced_addresses()
            .complete_managed_readback(ticket, permitted, verified);
    }

    /// What a filter set covers: the destinations it scopes to (deduplicated,
    /// in emission order, both families) and whether the leak guard had a
    /// resolved tunnel when it was built. Both are read off the filters, so
    /// the install and the reconcile path cannot derive them differently.
    ///
    /// Only host-scoped filters contribute here; a rule's network is read by
    /// [`Self::rule_networks_of`], since a subnet filter is mostly an exemption.
    pub(super) fn coverage_of(filters: &[WfpFilterSpec]) -> (Vec<std::net::IpAddr>, bool) {
        let mut seen = std::collections::HashSet::new();
        let destinations = filters
            .iter()
            .flat_map(Self::hosts_of)
            .filter(|ip| seen.insert(*ip))
            .collect();
        // The leak-guard emits an egress-via-secondary permit only when it has a
        // resolved adapter, so this is the tunnel's state without asking the OS
        // a second time.
        let secondary_resolved = filters.iter().any(|f| f.local_interface_luid.is_some());
        (destinations, secondary_resolved)
    }

    /// Every single host a filter names, v4 then v6.
    fn hosts_of(spec: &WfpFilterSpec) -> impl Iterator<Item = std::net::IpAddr> + '_ {
        spec.remote_ip
            .into_iter()
            .chain(spec.remote_ip_set.iter().copied())
            .map(std::net::IpAddr::V4)
            .chain(
                spec.remote_ip_set_v6
                    .iter()
                    .copied()
                    .map(std::net::IpAddr::V6),
            )
    }

    pub(super) fn upsert_state_with_destinations(
        &self,
        sid: &str,
        installed: Vec<WfpFilterId>,
        destinations: Vec<std::net::IpAddr>,
        networks: Vec<nrr_shared::ip_block::IpBlock>,
        secondary_resolved: bool,
    ) {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        g.insert(
            sid.to_string(),
            PerSidFilterSet {
                sid: sid.to_string(),
                installed,
                uncertain: Vec::new(),
                replay_required: false,
                destinations,
                secondary_resolved,
                networks,
            },
        );
    }

    /// The networks `sid`'s rules pin that this filter set carries. The set's
    /// other subnet filters are exemptions (LAN, link-local), which no rule
    /// changed, so only a network the rule book names counts. Empty — one map
    /// miss — while the book holds none.
    pub(super) fn rule_networks_of(
        sid: &str,
        filters: &[WfpFilterSpec],
    ) -> Vec<nrr_shared::ip_block::IpBlock> {
        let Some(index) = crate::fake_ip::global_rule_networks().for_principal(sid) else {
            return Vec::new();
        };
        let named = index.networks();
        let mut out: Vec<nrr_shared::ip_block::IpBlock> = filters
            .iter()
            .filter_map(|spec| {
                let (net, prefix) = spec.remote_subnet?;
                nrr_shared::ip_block::IpBlock::new(std::net::IpAddr::V4(net), prefix)
            })
            .filter(|block| named.contains(block))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The course of each destination `filters` name, read the way the engine
    /// arbitrates them: an egress-conditional permit for the additional link
    /// outranks every rule band, so its destination is the tunnel's; a block
    /// with no such permit leaves it no course; plain permits alone put it on
    /// the main link. Networks count only when the rule book names them.
    pub(super) fn courses_of(
        filters: &[WfpFilterSpec],
        rule_networks: &[nrr_shared::ip_block::IpBlock],
    ) -> crate::routed_host_flow_refresh::Courses {
        use crate::routed_host_flow_refresh::{Course, Courses};
        #[derive(Default, Clone, Copy)]
        struct Seen {
            via_secondary: bool,
            blocked: bool,
        }
        impl Seen {
            fn mark(&mut self, spec: &WfpFilterSpec) {
                match spec.action {
                    WfpAction::Permit if spec.local_interface_luid.is_some() => {
                        self.via_secondary = true;
                    }
                    WfpAction::Permit => {}
                    WfpAction::Block => self.blocked = true,
                }
            }
            fn course(self) -> Option<Course> {
                if self.via_secondary {
                    Some(Course::Secondary)
                } else if self.blocked {
                    None
                } else {
                    Some(Course::Primary)
                }
            }
        }
        let mut hosts: std::collections::HashMap<std::net::IpAddr, Seen> =
            std::collections::HashMap::new();
        let mut networks: std::collections::HashMap<nrr_shared::ip_block::IpBlock, Seen> =
            std::collections::HashMap::new();
        for spec in filters {
            for ip in Self::hosts_of(spec) {
                hosts.entry(ip).or_default().mark(spec);
            }
            let named = spec
                .remote_subnet
                .and_then(|(net, prefix)| {
                    nrr_shared::ip_block::IpBlock::new(std::net::IpAddr::V4(net), prefix)
                })
                .or_else(|| {
                    spec.remote_subnet_v6.and_then(|(net, prefix)| {
                        nrr_shared::ip_block::IpBlock::new(std::net::IpAddr::V6(net), prefix)
                    })
                })
                .filter(|block| rule_networks.contains(block));
            if let Some(block) = named {
                networks.entry(block).or_default().mark(spec);
            }
        }
        let mut courses = Courses::default();
        for (host, seen) in hosts {
            if let Some(course) = seen.course() {
                courses.insert_host(host, course);
            }
        }
        for (network, seen) in networks {
            if let Some(course) = seen.course() {
                courses.insert_network(network, course);
            }
        }
        courses
    }

    /// Tear down live connections to destinations this install just started
    /// enforcing, and report which ones those were.
    ///
    /// Why it cannot wait for the drop: a socket opened before the rule existed
    /// keeps the interface it was bound to for life. On a newly pinned
    /// destination the connect-time filters never see it again, so the
    /// half-loaded page the user just added a rule for goes on using the wrong
    /// link until something breaks it.
    ///
    /// Only additions count — re-listing a destination that was already
    /// enforced would tear down the very connections the previous teardown
    /// established — with one exception: when the additional adapter just
    /// became resolvable, every destination steered onto it is swept. Its
    /// addresses did not change while the tunnel was down, so the "new
    /// destinations" rule finds nothing, and the sockets the browser opened
    /// over the main link would ride it until they died on their own.
    ///
    /// Only `sid`'s own connections go, none to an address a direct host
    /// shares, none riding a link that is neither of `sid`'s, and none already
    /// on the link the plan assigns: [`crate::routed_host_flow_refresh::flows_to_reset`].
    pub(super) fn tear_down_flows_to_new_destinations(
        &self,
        sid: &str,
        filters: &[WfpFilterSpec],
        destinations: &[std::net::IpAddr],
        networks: &[nrr_shared::ip_block::IpBlock],
        secondary_resolved: bool,
    ) {
        use crate::routed_host_flow_refresh::Course;
        let Some(reset) = self.stale_flow_reset.as_ref() else {
            return;
        };
        let (previous, previous_networks, was_resolved) = {
            let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            match g.get(sid) {
                Some(state) => (
                    state
                        .destinations
                        .iter()
                        .copied()
                        .collect::<std::collections::HashSet<_>>(),
                    state.networks.clone(),
                    state.secondary_resolved,
                ),
                None => (std::collections::HashSet::new(), Vec::new(), false),
            }
        };
        let tunnel_came_up = secondary_resolved && !was_resolved;
        // Walked only on the edge or once something is connected: this runs on
        // every reconcile, and the courses read every filter.
        let mut courses = tunnel_came_up.then(|| Self::courses_of(filters, networks));
        let (hosts, nets): (Vec<std::net::IpAddr>, Vec<nrr_shared::ip_block::IpBlock>) =
            match courses.as_ref() {
                Some(courses) => (
                    destinations
                        .iter()
                        .copied()
                        .filter(|ip| courses.of(*ip) == Some(Course::Secondary))
                        .collect(),
                    networks
                        .iter()
                        .copied()
                        .filter(|net| courses.of_network(*net) == Some(Course::Secondary))
                        .collect(),
                ),
                None => (
                    destinations
                        .iter()
                        .copied()
                        .filter(|ip| !previous.contains(ip))
                        .collect(),
                    networks
                        .iter()
                        .copied()
                        .filter(|net| !previous_networks.contains(net))
                        .collect(),
                ),
            };
        let fresh = hosts.len() + nets.len();
        let Some(outcome) = crate::routed_host_flow_refresh::reset_owner_flows(
            reset.as_ref(),
            self.fqdn_cache.as_ref(),
            sid,
            &nrr_platform_api::fake_ip::stale_flows::FlowTargets::new(hosts, nets),
            || crate::routed_host_flow_refresh::FlowPaths {
                links: (self.flow_links_resolver)(sid, &(self.machine_reader)()),
                courses: courses
                    .take()
                    .unwrap_or_else(|| Self::courses_of(filters, networks)),
            },
        ) else {
            return;
        };
        let decision = &outcome.decision;
        let torn_down = outcome.torn_down;
        if torn_down > 0 {
            let cause = if tunnel_came_up {
                crate::flow_reset_log::ResetCause::TunnelCameUp
            } else {
                crate::flow_reset_log::ResetCause::NewDestination
            };
            crate::flow_reset_log::log_reset_flows(Some(sid), &decision.reset, |_| (None, cause));
            tracing::info!(
                target: "nrr::per_sid_orchestrator",
                msg_key = "persid-apply-flows-torn-down",
                sid,
                torn_down,
                destinations = fresh,
                tunnel_came_up,
                kept_shared = decision.kept_shared,
                kept_other_owner = decision.kept_other_owner,
                kept_unknown_owner = decision.kept_unknown_owner,
                kept_other_link = decision.kept_other_link,
                kept_on_course = decision.kept_on_course,
                "tore down connections that predate the route now in force (a tunnel that just came up, or destinations this activation started enforcing) — the application reconnects over that route instead of finishing on the old link",
            );
        }
    }
}

/// Past this many new host pins one table plan is cheaper than as many scoped
/// ones, and a batch that large is a rule change, not a learnt address.
const SCOPED_ROUTE_SYNC_MAX_HOSTS: usize = 32;

/// Run the route-before-block hook. A failure does not hold the block back:
/// an unrouted pin is over-coverage until the retry its builder scheduled.
fn run_route_sync(route_sync: &RouteSyncHook) {
    if let Err(error) = route_sync() {
        tracing::warn!(
            target: "nrr::route-coordinator",
            msg_key = "svc-persid-route-sync-before-pin-failed",
            error = %error,
            "route sync before installing new destination pins failed",
        );
    }
}

#[cfg(test)]
mod readback_condition_tests {
    use super::*;
    use nrr_platform_api::types::{WfpAction, WfpFilterId, WfpLayerKey};

    #[test]
    fn same_id_does_not_confirm_a_different_interface_or_user() {
        let spec = WfpFilterSpec {
            id: WfpFilterId { raw: 1 },
            layer: WfpLayerKey::AleAuthConnectV4,
            action: WfpAction::Permit,
            remote_ip: Some(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight: 10,
            user_sid: Some("user-a".into()),
            app_pattern: None,
            local_interface_luid: Some(7),
            remote_subnet: None,
            remote_subnet_v6: None,
            remote_subnet_set: Vec::new(),
            ip_protocol: None,
        };
        let record = WfpFilterRecord {
            id: spec.id,
            layer: spec.layer,
            action: spec.action,
            address_projection_complete: true,
            remote_ip: spec.remote_ip,
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight: spec.weight,
            user_sid: spec.user_sid.clone(),
            app_pattern: None,
            local_interface_luid: Some(7),
            remote_subnet: None,
            remote_subnet_v6: None,
            remote_subnet_set: Vec::new(),
            ip_protocol: None,
        };
        assert!(readback_matches_spec(&record, &spec));
        let mut other = record.clone();
        other.address_projection_complete = false;
        assert!(!readback_matches_spec(&other, &spec));
        other = record.clone();
        other.local_interface_luid = Some(8);
        assert!(!readback_matches_spec(&other, &spec));
        other = record.clone();
        other.user_sid = Some("user-b".into());
        assert!(!readback_matches_spec(&other, &spec));
        other = record.clone();
        other.ip_protocol = Some(17);
        assert!(!readback_matches_spec(&other, &spec));
        let mut app_scoped = spec;
        app_scoped.app_pattern = Some("app.exe".into());
        assert!(!readback_matches_spec(&record, &app_scoped));
    }
}
