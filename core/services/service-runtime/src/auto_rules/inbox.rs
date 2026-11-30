//! What the user does with a suggestion: list, accept, dismiss, restore, forget.
//!
//! These are the only entry points that author a rule or retire a candidate,
//! so the suppression bookkeeping that keeps a dismissed suggestion from
//! coming straight back lives on this side of the engine.

use super::*;

impl AutoRulesEngine {
    /// Hosts `sid`'s own observation saw together with `site` or a name under
    /// it, most shared windows first. Reads the ledger, learns nothing.
    pub fn seen_with(&self, sid: &str, site: &str, limit: usize) -> Vec<String> {
        let ledgers = self.ledgers.lock().unwrap_or_else(|p| p.into_inner());
        ledgers.get(sid).map_or_else(Vec::new, |entry| {
            entry.ledger.seen_with(
                |anchor| nrr_domain::decision_matching::match_suffix_domain(anchor, site),
                limit,
            )
        })
    }

    pub fn candidates(&self, sid: &str) -> Vec<AutoRuleCandidateDto> {
        self.candidates_under(sid, self.rules.active_rules_for(sid).as_ref())
    }

    /// [`Self::candidates`] against a rules snapshot the caller already holds.
    pub(super) fn candidates_under(
        &self,
        sid: &str,
        snapshot: Option<&ActiveRulesSnapshot>,
    ) -> Vec<AutoRuleCandidateDto> {
        self.candidate_groups(sid, snapshot)
            .into_iter()
            .map(|(dto, _)| dto)
            .collect()
    }

    pub(super) fn candidate_groups(
        &self,
        sid: &str,
        snapshot: Option<&ActiveRulesSnapshot>,
    ) -> Vec<(AutoRuleCandidateDto, Vec<String>)> {
        let refusing: Vec<String> = self
            .refusing_anchors
            .as_ref()
            .map(|read| read(sid))
            .unwrap_or_default();
        // An address the rules already cover has nothing left to approve, and
        // it gets covered in ways this engine never observes: a rule typed by
        // hand, a preset import, a revision another session activated, or the
        // user accepting the offer itself. `suppressed_ids` only closes the
        // same-session race — this is the check the read path was documented to
        // make and did not, which left an accepted suggestion standing forever.
        let visible: Vec<AutoRuleCandidateDto> = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(sid)
            .map(|v| {
                v.iter()
                    .filter(|c| !is_own_application_offer(&c.dto) && !unconfirmed_scope(&c.dto))
                    .filter(|c| !offer_covered(snapshot, &c.dto))
                    .filter_map(|c| {
                        let mut dto = c.dto.clone();
                        self.refresh_self_signed_behavior(sid, &mut dto);
                        if !is_self_signed_signal(&dto.signal)
                            && self.companion_responds(sid, &dto.proposed_match)
                        {
                            dto.primary_behavior = AUTO_RULE_PRIMARY_BEHAVIOR_RESPONDS.to_string();
                        }
                        // A host that answers on the main link has nothing left
                        // to offer about itself — the inbox drops it outright
                        // rather than showing it greyed out, because unlike a
                        // companion there is no second question it could answer.
                        if settled_self_signed(&dto) {
                            return None;
                        }
                        // Neither link reaches it. The offer would move the
                        // host from one route that cannot carry it to another
                        // that cannot either — which is not a suggestion, it is
                        // somebody else's outage. Only a probe that RAN puts
                        // `Some(false)` here, so an unchecked offer is
                        // untouched by this.
                        if dto.secondary_reach == Some(false) && is_self_signed_signal(&dto.signal)
                        {
                            return None;
                        }
                        dto.anchor_refuses_main_link = refusing.contains(&dto.anchor);
                        // The same judgement the tray notice makes, carried to
                        // the inbox. Withholding an offer from one surface and
                        // presenting it as ordinary in the other is how a host
                        // the main route already serves read as "your site
                        // needs this".
                        dto.served_by_main_link =
                            served_by_main_link(&dto, dto.anchor_refuses_main_link);
                        // Only an offer with a real anchor can answer this: a
                        // self-signed one IS its own anchor, so the comparison
                        // would say "the site's own name" about every host.
                        dto.third_party = (!is_self_signed_signal(&dto.signal))
                            .then(|| !shares_registrable_domain(&dto.anchor, &dto.proposed_match));
                        Some(dto)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut groups: Vec<(AutoRuleCandidateDto, Vec<String>)> = Vec::new();
        for dto in visible
            .iter()
            .filter(|dto| dto.match_kind == AUTO_RULE_MATCH_KIND_SUFFIX)
        {
            if let Some(apex) = visible.iter().find(|other| www_offer_pair(other, dto)) {
                let mut shown = dto.clone();
                for host in [
                    &apex.anchor,
                    &apex.proposed_match,
                    &dto.anchor,
                    &dto.proposed_match,
                ] {
                    if !shown.observed_members.contains(host) {
                        shown.observed_members.push(host.clone());
                    }
                }
                groups.push((shown, vec![dto.id.clone(), apex.id.clone()]));
            }
        }
        for dto in visible {
            if !groups.iter().any(|(_, ids)| ids.contains(&dto.id)) {
                groups.push((dto.clone(), vec![dto.id]));
            }
        }
        groups
    }

    /// Durable half of the read-path checks: drop offers with nothing left to
    /// ask, so they do not come back after a restart. Runs on the tick, which
    /// owns a clock.
    ///
    /// Two ways an offer runs out of question: a rule now covers its address,
    /// or — for one a host made about itself — the main link started carrying
    /// the host. Both are withdrawals, not refusals: the evidence that earned
    /// the offer stopped being true.
    pub(super) fn retire_covered(&self, sid: &str, snapshot: &ActiveRulesSnapshot, now_ms: i64) {
        let mut guard = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = guard.get_mut(sid) else {
            return;
        };
        let before = entry.len();
        let exclusions = RuleBookExclusions {
            book: &snapshot.rule_book,
        };
        let mut answered = 0_usize;
        let mut retired_offers = Vec::new();
        entry.retain(|c| {
            let host = c.dto.proposed_match.as_str();
            if unconfirmed_scope(&c.dto) || is_own_application_offer(&c.dto) {
                retired_offers.push((
                    c.dto.clone(),
                    DiscoveryDecision::new(
                        "candidate",
                        "hidden",
                        if is_own_application_offer(&c.dto) {
                            "own-process"
                        } else {
                            "scope-unconfirmed"
                        },
                    ),
                ));
                return false;
            }
            if is_app_offer(&c.dto) {
                if app_covered(&snapshot.rule_book, host) {
                    retired_offers.push((
                        c.dto.clone(),
                        DiscoveryDecision::new("candidate", "hidden", "already-covered"),
                    ));
                    return false;
                }
                return true;
            }
            if exclusions.is_rule_host(host) || exclusions.is_matched_by_existing_rule(host) {
                retired_offers.push((
                    c.dto.clone(),
                    DiscoveryDecision::new("candidate", "hidden", "already-covered"),
                ));
                return false;
            }
            if is_self_signed_signal(&c.dto.signal)
                && !independent_finding(&c.dto)
                && self.main_link_behavior(sid, host) == PrimaryBehavior::Responds
            {
                answered += 1;
                retired_offers.push((
                    c.dto.clone(),
                    DiscoveryDecision::new("health", "hidden", "primary-responds"),
                ));
                return false;
            }
            true
        });
        let retired = before - entry.len();
        let updated = (retired > 0).then(|| entry.clone());
        drop(guard);
        if let Some(updated) = updated {
            tracing::debug!(
                target: "nrr::auto-rules",
                sid = %sid,
                retired,
                answered_on_the_main_link = answered,
                "suggestions with nothing left to ask were withdrawn",
            );
            self.persist_pending(sid, &updated, now_ms);
        }
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(now_ms.max(0) as u64);
        for (dto, decision) in retired_offers {
            self.record_candidate_discovery(sid, &dto, decision, now);
        }
    }

    /// Does any parked suggestion for the ADDITIONAL route already cover
    /// `hostname`?
    ///
    /// Read by the DNS answer path, which must not steer such a host onto the
    /// primary link as if it were unrelated collateral — see
    /// [`crate::dns_resolver::CompanionCandidateLookup`]. Every principal is
    /// consulted: the answer path is one per service, and Free has a single
    /// routing-active user, so "any user suspects this host" is the useful
    /// question and the map holds a handful of entries.
    pub fn covers_pending_secondary_host(&self, hostname: &str) -> bool {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return false;
        }
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .flatten()
            .filter(|c| c.dto.route == RouteRole::Secondary.slug())
            // A candidate the tray will not even ask about must not change
            // where traffic goes: leaving it "pinned as if accepted" routed a
            // host the user reaches perfectly well on the main link.
            .filter(|c| !settled_by_the_main_link(&c.dto))
            // Review-only findings cannot steer traffic before acceptance.
            .filter(|c| !requires_review(&c.dto))
            .any(|c| {
                let m = c.dto.proposed_match.trim_matches('.').to_ascii_lowercase();
                if m.is_empty() {
                    return false;
                }
                // Subdomains count for BOTH kinds, because that is what
                // accepting writes: `CanonicalRuleSet::with_subdomain_rules`
                // expands every exact rule into a suffix one, so an exact
                // suggestion for `cdninsta.test` would cover
                // `static.cdninsta.test` the moment it is accepted.
                // Reading it narrower here let the collateral rescue yank that
                // subdomain onto the primary while its parent was on offer.
                host == m || host.ends_with(&format!(".{m}"))
            })
    }

    /// `autorules.candidates.accept` — author the named suggestions into `sid`'s
    /// own rules with reason `user-confirmed`.
    ///
    /// Ids the pending set no longer holds are counted as `unknown` rather than
    /// failing the call: the set is in-memory and may have been recomputed
    /// between the list and the answer, and refusing the whole batch over one
    /// stale id would lose the user's decision about the others.
    ///
    /// `as_any_zone` writes each offer that names a site in another zone
    /// (`any-zone-site`) as that site in every zone instead.
    pub fn accept(
        &self,
        sid: &str,
        ids: &[String],
        as_any_zone: bool,
        now: SystemTime,
    ) -> Result<ActionSummary, AuthorError> {
        let (selected, unknown) = self.take_selected(sid, ids, unix_ms(now));
        if selected.is_empty() {
            return Ok(ActionSummary {
                applied: 0,
                unknown,
                pending: self.pending_count_after_answer(sid),
                anchor_skipped: false,
            });
        }
        let author = self.author.get().ok_or_else(|| {
            // Put the suggestions back — the user's answer was not applied, so
            // the offer must survive for them to answer it again.
            self.park(sid, selected.clone(), unix_ms(now));
            AuthorError {
                code: "authoring-unavailable".to_string(),
                message: "this service build cannot write rules".to_string(),
            }
        })?;
        let rules: Vec<AuthoredRule> = selected
            .iter()
            .filter(|candidate| {
                !selected
                    .iter()
                    .any(|other| www_offer_pair(&candidate.dto, &other.dto))
            })
            .map(|candidate| {
                let mut rule = candidate.authored_rule();
                if as_any_zone && !candidate.dto.any_zone_site.is_empty() {
                    rule.match_kind = AuthoredMatchKind::AnyZoneSite;
                    rule.value = candidate.dto.any_zone_site.clone();
                }
                rule
            })
            .collect();
        let correlation = format!("auto-rules-accept-{}", unix_ms(now));
        match author.author_with_outcome(
            sid,
            &AutoRuleReason::UserConfirmed,
            &rules,
            now,
            &correlation,
        ) {
            Ok(outcome) => {
                self.remember_authored(sid, &selected);
                self.forget_answered(sid, &selected);
                for candidate in &selected {
                    self.record_candidate_discovery(
                        sid,
                        &candidate.dto,
                        DiscoveryDecision::new("candidate", "hidden", "already-covered"),
                        now,
                    );
                }
                tracing::info!(
                    target: "nrr::auto-rules",
                    msg_key = "autorules-inbox-accepted",
                    sid = %sid,
                    accepted = selected.len(),
                    anchor = %top_anchor(&selected),
                    "user accepted suggested addresses — added to their own rules",
                );
                Ok(ActionSummary {
                    applied: selected.len() as u32,
                    unknown,
                    pending: self.pending_count_after_answer(sid),
                    anchor_skipped: outcome.anchor_skipped,
                })
            }
            Err(e) => {
                // A refused write (rule cap, unacknowledged security alert, a
                // policy error) leaves the offer standing so the user can retry
                // once they have dealt with the cause.
                self.park(sid, selected, unix_ms(now));
                tracing::warn!(
                    target: "nrr::auto-rules",
                    msg_key = "autorules-inbox-accept-failed",
                    sid = %sid,
                    code = %e.code,
                    error = %e.message,
                    "could not add the accepted addresses",
                );
                Err(e)
            }
        }
    }

    /// `autorules.candidates.dismiss` — refuse the named suggestions and
    /// remember the refusal across restarts.
    pub fn dismiss(&self, sid: &str, ids: &[String], now: SystemTime) -> ActionSummary {
        let (selected, unknown) = self.take_selected(sid, ids, unix_ms(now));
        if selected.is_empty() {
            return ActionSummary {
                applied: 0,
                unknown,
                pending: self.pending_count_after_answer(sid),
                anchor_skipped: false,
            };
        }
        let records: Vec<AutoRuleDismissal> =
            selected.iter().map(PendingCandidate::dismissal).collect();
        self.dismissals.record(sid, &records, unix_ms(now));
        {
            let mut guard = self.dismissed.lock().unwrap_or_else(|p| p.into_inner());
            let entry = guard.entry(sid.to_string()).or_default();
            for c in &selected {
                entry.insert(c.dto.id.clone());
            }
        }
        // The refusal record keeps the offer for "restore"; the counters are
        // not needed for it.
        self.forget_answered(sid, &selected);
        for candidate in &selected {
            self.record_candidate_discovery(
                sid,
                &candidate.dto,
                DiscoveryDecision::new("candidate", "hidden", "user-dismissed"),
                now,
            );
        }
        tracing::info!(
            target: "nrr::auto-rules",
            msg_key = "autorules-inbox-dismissed",
            sid = %sid,
            dismissed = selected.len(),
            anchor = %top_anchor(&selected),
            "user declined suggested addresses — they will not be offered again",
        );
        ActionSummary {
            applied: (ids.len() as u32).saturating_sub(unknown),
            unknown,
            pending: self.pending_count_after_answer(sid),
            anchor_skipped: false,
        }
    }

    /// `autorules.dismissed.list` — refusals `sid` has recorded, most recent
    /// first, for a "review your declined suggestions" surface.
    pub fn list_dismissed(&self, sid: &str) -> Vec<AutoRuleDismissedEntryDto> {
        self.dismissals
            .list(sid)
            .into_iter()
            .map(|r| AutoRuleDismissedEntryDto {
                candidate_id: r.candidate_id,
                anchor: r.anchor,
                proposed_match: r.proposed_match,
                dismissed_at_unix_ms: r.dismissed_at,
            })
            .collect()
    }

    /// `autorules.dismissed.restore` — undoes refusals and puts the offers back
    /// on the list.
    ///
    /// Restoring used to lift the suppression and nothing else, leaving the
    /// host to re-earn its place from fresh observations. In practice the
    /// evidence had usually aged out of the ledger, so the row the user just
    /// asked for simply never came back. The refusal record now carries the
    /// offer itself, so it returns immediately; a refusal written before that
    /// column existed still only lifts the suppression.
    pub fn restore_dismissed(&self, sid: &str, ids: &[String], now: SystemTime) -> ActionSummary {
        let stored: HashMap<String, String> = self
            .dismissals
            .list(sid)
            .into_iter()
            .map(|r| (r.candidate_id, r.dto_json))
            .collect();
        let mut restored = 0_u32;
        let mut unknown = 0_u32;
        let mut back: Vec<PendingCandidate> = Vec::new();
        for id in ids {
            if !self.dismissals.forget(sid, id) {
                unknown += 1;
                continue;
            }
            restored += 1;
            if let Some(candidate) = stored
                .get(id)
                .filter(|json| !json.is_empty())
                .and_then(|json| serde_json::from_str::<AutoRuleCandidateDto>(json).ok())
                .and_then(PendingCandidate::from_dto)
            {
                back.push(candidate);
            }
        }
        {
            let mut guard = self.dismissed.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.get_mut(sid) {
                for id in ids {
                    entry.remove(id);
                }
            }
        }
        // After the suppression is lifted, never before: `park` drops anything
        // still on the refused list.
        let re_offered = if back.is_empty() {
            0
        } else {
            self.park(sid, back, unix_ms(now)).0
        };
        if restored > 0 {
            tracing::info!(
                target: "nrr::auto-rules",
                msg_key = "autorules-inbox-restored",
                sid = %sid,
                restored,
                re_offered,
                "user restored declined addresses — back on the list",
            );
        }
        ActionSummary {
            applied: restored,
            unknown,
            pending: self.pending_count_after_answer(sid),
            anchor_skipped: false,
        }
    }

    /// `autorules.candidates.forget` — erases every trace of these suggestions
    /// for `sid`: the pending offer, the durable refusal, and the quiet period
    /// that follows authoring.
    ///
    /// Distinct from [`Self::restore_dismissed`], which lifts a refusal but
    /// leaves the rest of the service's memory of the answer intact. This is
    /// the "ask me again from scratch" answer, so the host returns the moment
    /// the observation feed earns it a second time.
    pub fn forget_candidates(&self, sid: &str, ids: &[String], now: SystemTime) -> ActionSummary {
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let (dropped, remaining) = {
            let mut guard = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            let entry = guard.entry(sid.to_string()).or_default();
            let before = entry.len();
            entry.retain(|c| !wanted.contains(c.dto.id.as_str()));
            let snapshot = entry.clone();
            (before - entry.len(), snapshot)
        };
        self.persist_pending(sid, &remaining, unix_ms(now));

        let mut forgotten = dropped as u32;
        for id in ids {
            if self.dismissals.forget(sid, id) {
                forgotten += 1;
            }
        }
        {
            let mut guard = self.dismissed.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.get_mut(sid) {
                entry.retain(|id| !wanted.contains(id.as_str()));
            }
        }
        {
            let mut guard = self.authored.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.get_mut(sid) {
                entry.retain(|id, _| !wanted.contains(id.as_str()));
            }
        }
        self.forget_discovery_candidates(sid, &wanted);
        if forgotten > 0 {
            tracing::info!(
                target: "nrr::auto-rules",
                msg_key = "autorules-inbox-erased",
                sid = %sid,
                forgotten,
                "user erased suggestions — they may be offered again from scratch",
            );
        }
        ActionSummary {
            applied: forgotten,
            unknown: (ids.len() as u32).saturating_sub(forgotten),
            pending: self.pending_count_after_answer(sid),
            anchor_skipped: false,
        }
    }

    // ── Internals ────────────────────────────────────────────────────────────

    /// Drop from `sid`'s ledger the hosts these answered offers named: the
    /// evidence earned its answer and has nothing left to earn.
    fn forget_answered(&self, sid: &str, answered: &[PendingCandidate]) {
        let named: Vec<String> = answered
            .iter()
            .filter(|c| !is_app_offer(&c.dto))
            .map(|c| c.dto.proposed_match.trim_matches('.').to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        if named.is_empty() {
            return;
        }
        let mut ledgers = self.ledgers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = ledgers.get_mut(sid) {
            entry.ledger.forget_candidates(|host| {
                named
                    .iter()
                    .any(|m| nrr_domain::decision_matching::match_suffix_domain(host, m))
            });
        }
    }
}
