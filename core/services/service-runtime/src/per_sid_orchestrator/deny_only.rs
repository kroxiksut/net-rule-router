//! What a user who bound no connection still gets: their denies.
//!
//! A deny installs no route and arms no guard, so it has no reason to wait for
//! one. Everything else the rule book says needs a connection and stays off.

use super::*;
use crate::enforcement_planner::Ipv6Guard;

impl PerSidApplyOrchestrator {
    /// The deny filters of a user with no route policy, from the same plan the
    /// policy path installs; [`ComputedFilterSet::NoPolicy`] when there are none.
    pub(super) fn compute_deny_filters_without_policy(
        &self,
        sid: &str,
        log_unresolved: bool,
        rules_override: Option<RulesOverride<'_>>,
        intent: ComputeIntent,
    ) -> Result<ComputedFilterSet, OrchestratorError> {
        let SourcedRulesSnapshot {
            snapshot: rules,
            source: book_source,
            decode_generation: book_decode_generation,
        } = self.read_rules_for_compute(sid, rules_override)?;
        if !crate::rule_book_facts::has_deny_rules(&rules.rule_book) {
            return Ok(ComputedFilterSet::NoPolicy {
                book_source,
                book_decode_generation,
            });
        }
        let cache_snapshot = self
            .fqdn_cache
            .snapshot_for_principal(sid)
            .map_err(OrchestratorError::CacheUnreadable)?;
        let fqdn_cache = crate::fqdn_cache_lookup::snapshot_or_live(
            cache_snapshot.as_deref(),
            self.fqdn_cache.as_ref(),
        );
        let denylist = crate::secondary_ip_policy::secondary_ip_denylist(
            &rules.rule_book.secondary,
            fqdn_cache,
            nrr_domain::shared_ip::SharedIpPolicy::default(),
        );
        let machine = (self.machine_reader)();
        let ipv6 = Ipv6Guard::from_links(machine.adapters().unwrap_or_default(), None, &[]);
        let out = generate_filters(CodegenInput {
            sid,
            rule_book: &rules.rule_book,
            fqdn_cache,
            app_observations: self.app_observations.as_ref(),
            app_resolver: self.app_resolver.as_ref(),
            secondary_ip_denylist: &denylist,
            zone_priority_over_ip: false,
            app_rules_take_all_addresses: false,
            families: ipv6.families(),
            packet_blocks: super::PACKET_BLOCKS,
        });
        #[cfg(windows)]
        let (rule_filters, findings) = match self.neutral_route_filters(
            sid,
            &rules.rule_book,
            fqdn_cache,
            self.app_observations.as_ref(),
            &denylist,
            false,
            false,
            ipv6,
        ) {
            Some(neutral) => {
                let _ = self.compare_with_codegen(sid, &neutral.filters, &out.filters);
                let findings = super::findings::PassFindings::from_plan(&neutral.report);
                #[cfg(test)]
                assert_eq!(
                    super::findings::PassFindings::from_plan(&neutral.report).normalized(),
                    super::findings::PassFindings::from_codegen(&out.diagnostics).normalized(),
                    "the plan reports what the codegen reported"
                );
                (neutral.filters, findings)
            }
            None => (
                out.filters,
                super::findings::PassFindings::from_codegen(&out.diagnostics),
            ),
        };
        #[cfg(not(windows))]
        let (rule_filters, findings) = (
            out.filters,
            super::findings::PassFindings::from_codegen(&out.diagnostics),
        );
        let unresolved_apps = findings.unresolved_apps;
        if log_unresolved && !unresolved_apps.is_empty() {
            // Info: a shared rule set naming programs this machine lacks is the
            // normal case, not a fault, and the GUI banner already lists them.
            tracing::info!(
                target: "nrr::app-resolver",
                msg_key = "persid-plan-app-rules-unresolved",
                sid = %sid,
                count = unresolved_apps.len(),
                apps = %unresolved_apps.join(", "),
                "application rules not enforced: no installed/running exe matched (checked App Paths, running processes, Program Files) — the per-app filters were not built",
            );
        }
        if let Some(status) = self
            .app_enforcement_status
            .as_ref()
            .filter(|_| intent.publishes())
        {
            status.set_unresolved(sid, unresolved_apps.clone());
            // A deny takes no addresses, so no rule here carries traffic.
            status.set_unrouted(sid, &[]);
            let mut conflicts =
                crate::rule_conflicts::rule_conflict_dtos(&findings.conflicts, &rules.rule_book);
            conflicts.extend(crate::rule_conflicts::protected_rule_dtos(
                &self.rules_provider.withheld_rules_for(sid),
            ));
            status.set_rule_conflicts(sid, conflicts);
        }
        // Route permits ride a route, and there is none here; a narrower rule
        // inside a deny is already cut out of it by the plan. A program deny's
        // loopback permit is a hole in its own block, so it stays.
        let filters: Vec<WfpFilterSpec> = rule_filters
            .into_iter()
            .filter(|f| {
                f.action == WfpAction::Block || crate::wfp_codegen::is_deny_loopback_permit(f)
            })
            .collect();
        if !filters.iter().any(|f| f.action == WfpAction::Block) {
            return Ok(ComputedFilterSet::NoPolicy {
                book_source,
                book_decode_generation,
            });
        }
        Ok(ComputedFilterSet::Install(ComputedPlan {
            filters,
            book_source,
            book_decode_generation,
            without_route_policy: true,
            unresolved_apps,
        }))
    }
}
