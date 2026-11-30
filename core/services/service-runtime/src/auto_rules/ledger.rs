//! Per-principal bookkeeping: settings memos, parking, persistence, expiry.
//!
//! The methods are `pub(super)` rather than private because the split above
//! put their callers in sibling modules; nothing here is part of the engine's
//! public surface.

use super::*;

impl AutoRulesEngine {
    /// `sid`'s companion-discovery settings, memoised for [`MODE_MEMO_TTL`].
    pub(super) fn settings(&self, sid: &str) -> PrincipalSettings {
        let mut memo = self.settings_memo.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((settings, at)) = memo.get(sid) {
            if at.elapsed() < MODE_MEMO_TTL {
                return *settings;
            }
        }
        let settings = PrincipalSettings {
            mode: (self.mode_for)(sid),
            eager_delivery_names: self
                .eager_delivery_for
                .as_ref()
                .is_some_and(|read| read(sid)),
            behavior_mode: self
                .behavior_mode_for
                .as_ref()
                .map_or(RouteBehaviorMode::PreferPrimary, |read| read(sid)),
        };
        memo.insert(sid.to_string(), (settings, Instant::now()));
        settings
    }

    pub(super) fn mode(&self, sid: &str) -> AutoRulesMode {
        self.settings(sid).mode
    }

    /// Whether `sid` has suggestions on at all: with them off nothing about
    /// their traffic is worth a lookup.
    pub fn learns_for(&self, sid: &str) -> bool {
        self.mode(sid) != AutoRulesMode::Off
    }

    /// The route `sid`'s unmatched traffic takes, from the user's policy.
    pub(super) fn default_route_role(&self, sid: &str) -> RouteRole {
        self.settings(sid).behavior_mode.default_route_role()
    }

    /// Forces the next settings read to hit the source. Production refreshes on
    /// the [`MODE_MEMO_TTL`] timer; a test cannot wait for it.
    #[cfg(test)]
    pub(super) fn expire_settings_memo(&self) {
        self.settings_memo
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Ages every authored-suppression entry past its window. A test cannot wait
    /// out [`AUTHORED_SUPPRESSION`]. `false` on a machine up for less than the
    /// window: `Instant` cannot predate boot, so no such moment exists.
    #[cfg(test)]
    #[must_use]
    pub(super) fn expire_authored_suppression(&self) -> bool {
        let Some(stale) = Instant::now().checked_sub(AUTHORED_SUPPRESSION + Duration::from_secs(1))
        else {
            return false;
        };
        for entry in self
            .authored
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values_mut()
        {
            for at in entry.values_mut() {
                *at = stale;
            }
        }
        true
    }

    /// Drop learned offers and durable evidence when collection turns off.
    pub(super) fn forget(&self, sid: &str) {
        self.http_primary
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(owner, _), _| owner != sid);
        self.ledgers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        self.pending_store.clear(sid);
        if let Some(store) = self.evidence_store.as_ref() {
            store.clear(sid);
        }
        self.evidence_saved_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
    }

    /// A full reset of `sid`: everything the engine holds for them, memory and
    /// the durable mirrors alike, so the next tick has nothing to write back.
    fn forget_everything_of(&self, sid: &str) {
        self.forget(sid);
        self.dismissed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        self.authored
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        {
            let mut states = self.publish_state.lock().unwrap_or_else(|p| p.into_inner());
            states.remove(sid);
            self.discovery
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .forget_principal(sid);
        }
        self.unreachable_told
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(owner, _), _| owner != sid);
        self.quiet_note
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        self.settings_memo
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        self.twin_cleanup
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
        self.forget_verify_state(sid);
    }

    /// The number every badge reports: offers the inbox shows by default.
    pub(super) fn pending_count(&self, sid: &str) -> usize {
        shown_by_default_count(&self.candidates(sid))
    }

    /// [`Self::pending_count`] after an answer, told to every surface: the one
    /// that answered reads the reply, the others the push.
    pub(super) fn pending_count_after_answer(&self, sid: &str) -> usize {
        let pending = self.pending_count(sid);
        self.publish_count(sid, pending as u64);
        pending
    }

    /// [`Self::pending_count`] against a rules snapshot the caller already holds.
    pub(super) fn pending_count_under(&self, sid: &str, snapshot: &ActiveRulesSnapshot) -> usize {
        shown_by_default_count(&self.candidates_under(sid, Some(snapshot)))
    }

    /// Ids that must not be offered: refused earlier (durable) or authored this
    /// session (the rule exists; the exclusions will catch it on the next read,
    /// this closes the race until then).
    pub(super) fn suppressed_ids(&self, sid: &str) -> HashSet<String> {
        let mut out = {
            let mut guard = self.dismissed.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .entry(sid.to_string())
                .or_insert_with(|| self.dismissals.load(sid))
                .clone()
        };
        let mut guard = self.authored.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(authored) = guard.get_mut(sid) {
            authored.retain(|_, at| at.elapsed() < AUTHORED_SUPPRESSION);
            out.extend(authored.keys().cloned());
        }
        out
    }

    pub(super) fn remember_authored(&self, sid: &str, candidates: &[PendingCandidate]) {
        let mut guard = self.authored.lock().unwrap_or_else(|p| p.into_inner());
        let entry = guard.entry(sid.to_string()).or_default();
        let now = Instant::now();
        for c in candidates {
            entry.insert(c.dto.id.clone(), now);
        }
    }

    /// Merges `fresh` into the pending set, returning `(newly added, total)`.
    ///
    /// Strongest first, so a consumer showing only the top of the list shows the
    /// most defensible offers.
    pub(super) fn park(
        &self,
        sid: &str,
        fresh: Vec<PendingCandidate>,
        now_ms: i64,
    ) -> (u32, usize) {
        let refreshed: HashSet<String> = fresh
            .iter()
            .map(|candidate| candidate.dto.id.clone())
            .collect();
        let mut guard = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        let entry = guard.entry(sid.to_string()).or_default();
        let obsolete: Vec<_> = entry
            .iter()
            .filter(|candidate| {
                unconfirmed_scope(&candidate.dto) || is_own_application_offer(&candidate.dto)
            })
            .map(|candidate| candidate.dto.clone())
            .collect();
        entry.retain(|candidate| {
            !unconfirmed_scope(&candidate.dto) && !is_own_application_offer(&candidate.dto)
        });
        let mut added = 0_u32;
        for mut candidate in fresh {
            match entry.iter_mut().find(|c| c.dto.id == candidate.dto.id) {
                // Refresh the evidence on an offer already standing — the user
                // sees current numbers whenever they get round to answering.
                // The "new basis" clock only advances when a consumer this
                // offer didn't have before shows up; unchanged evidence keeps
                // its date, which is what lets the tray sort by what's new.
                Some(existing) => {
                    if candidate.dto.secondary_reach.is_none() {
                        candidate.dto.secondary_reach = existing.dto.secondary_reach;
                    }
                    let known: HashSet<&str> = existing
                        .dto
                        .consumers
                        .iter()
                        .map(|c| c.hostname.as_str())
                        .collect();
                    let gained_consumer = candidate
                        .dto
                        .consumers
                        .iter()
                        .any(|c| !known.contains(c.hostname.as_str()));
                    candidate.dto.consumers_changed_unix_ms = if gained_consumer {
                        now_ms
                    } else {
                        existing.dto.consumers_changed_unix_ms
                    };
                    *existing = candidate;
                }
                None => {
                    // A `0` sentinel means this offer was never parked before
                    // (fresh out of `to_candidate`); a nonzero value means it is
                    // being restored after a failed accept/author, and its own
                    // "first appeared" date must survive the round trip.
                    if candidate.dto.consumers_changed_unix_ms == 0 {
                        candidate.dto.consumers_changed_unix_ms = now_ms;
                    }
                    entry.push(candidate);
                    added = added.saturating_add(1);
                }
            }
        }
        sort_and_cap(entry, sid);
        added = added.min(entry.len() as u32);
        let total = entry.len();
        let snapshot = entry.clone();
        drop(guard);
        self.persist_pending(sid, &snapshot, now_ms);
        for dto in obsolete {
            self.record_candidate_discovery(
                sid,
                &dto,
                DiscoveryDecision::new(
                    "candidate",
                    "hidden",
                    if is_own_application_offer(&dto) {
                        "own-process"
                    } else {
                        "scope-unconfirmed"
                    },
                ),
                SystemTime::UNIX_EPOCH + Duration::from_millis(now_ms.max(0) as u64),
            );
        }
        for candidate in snapshot
            .iter()
            .filter(|candidate| refreshed.contains(&candidate.dto.id))
        {
            self.record_candidate_discovery(
                sid,
                &candidate.dto,
                DiscoveryDecision::new("candidate", "ready", "offer-ready"),
                SystemTime::UNIX_EPOCH + Duration::from_millis(now_ms.max(0) as u64),
            );
        }
        (added, total)
    }

    /// Writes `sid`'s pending set through to the durable store, so the table
    /// mirrors memory after every change. An empty set clears the row instead
    /// of writing nothing, so a cleared-out queue does not leave a stale row.
    pub(super) fn persist_pending(&self, sid: &str, candidates: &[PendingCandidate], now_ms: i64) {
        if candidates.is_empty() {
            self.pending_store.clear(sid);
            return;
        }
        let records: Vec<AutoRulePendingRecord> = candidates
            .iter()
            .filter_map(|c| match serde_json::to_string(&c.dto) {
                Ok(dto_json) => Some(AutoRulePendingRecord {
                    candidate_id: c.dto.id.clone(),
                    route: c.dto.route.clone(),
                    match_kind: c.dto.match_kind.clone(),
                    dto_json,
                    parked_at: now_ms,
                }),
                Err(e) => {
                    tracing::warn!(
                        target: "nrr::auto-rules",
                        msg_key = "autorules-ledger-serialize-failed",
                        sid = %sid,
                        error = %e,
                        "could not serialize a pending suggestion — it will not survive a restart",
                    );
                    None
                }
            })
            .collect();
        self.pending_store.replace(sid, &records);
    }

    /// Forgets offers whose evidence has gone stale. An unanswered suggestion is
    /// not a debt: if the site still needs the address, the next visit re-earns
    /// it, and if it does not, the offer was noise.
    pub(super) fn expire_pending(&self, sid: &str, now_ms: i64) {
        let mut guard = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = guard.get_mut(sid) else {
            return;
        };
        let before = entry.len();
        entry.retain(|c| {
            let ttl = if is_self_signed_signal(&c.dto.signal) {
                SELF_SIGNED_PENDING_TTL_MS
            } else {
                PENDING_TTL_MS
            };
            now_ms.saturating_sub(c.dto.last_seen_unix_ms) <= ttl
        });
        let expired = before - entry.len();
        let snapshot = (expired > 0).then(|| entry.clone());
        drop(guard);
        if expired > 0 {
            tracing::debug!(
                target: "nrr::auto-rules",
                sid = %sid,
                expired,
                "dropped suggestions nobody answered and nothing refreshed",
            );
        }
        if let Some(snapshot) = snapshot {
            self.persist_pending(sid, &snapshot, now_ms);
        }
    }

    /// Removes the named candidates from the pending set, returning them
    /// alongside the count of ids that were not there.
    pub(super) fn take_selected(
        &self,
        sid: &str,
        ids: &[String],
        now_ms: i64,
    ) -> (Vec<PendingCandidate>, u32) {
        let snapshot = self.rules.active_rules_for(sid);
        let groups = self.candidate_groups(sid, snapshot.as_ref());
        let mut wanted: HashSet<String> = ids.iter().cloned().collect();
        for (shown, members) in groups {
            if wanted.contains(&shown.id) {
                wanted.extend(members);
            }
        }
        let mut guard = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = guard.get_mut(sid) else {
            return (Vec::new(), ids.len() as u32);
        };
        let mut selected = Vec::new();
        entry.retain(|c| {
            if wanted.contains(&c.dto.id)
                && !is_own_application_offer(&c.dto)
                && !unconfirmed_scope(&c.dto)
            {
                selected.push(c.clone());
                false
            } else {
                true
            }
        });
        let unknown = ids
            .iter()
            .filter(|id| !selected.iter().any(|c| &c.dto.id == *id))
            .count() as u32;
        let snapshot = (!selected.is_empty()).then(|| entry.clone());
        drop(guard);
        if let Some(snapshot) = snapshot {
            self.persist_pending(sid, &snapshot, now_ms);
        }
        (selected, unknown)
    }

    /// Unattended authoring excludes findings that still need human approval.
    /// Reverse DNS also needs approval because the address owner chose its name.
    pub(super) fn author_now(&self, sid: &str, fresh: &[PendingCandidate], now: SystemTime) -> u32 {
        let (asked, unasked): (Vec<PendingCandidate>, Vec<PendingCandidate>) = fresh
            .iter()
            .filter(|c| {
                !is_own_application_offer(&c.dto)
                    && !unconfirmed_scope(&c.dto)
                    && !settled_by_the_main_link(&c.dto)
            })
            .cloned()
            .partition(|c| {
                requires_review(&c.dto) || self.covers_reverse_named(sid, &c.dto.proposed_match)
            });
        if !asked.is_empty() {
            self.park(sid, asked, unix_ms(now));
        }
        if unasked.is_empty() {
            return 0;
        }
        let fresh = unasked.as_slice();
        let Some(author) = self.author.get() else {
            // No author wired: park rather than discard the finding, so wiring
            // authoring later does not start from zero. Nothing was authored.
            self.park(sid, fresh.to_vec(), unix_ms(now));
            return 0;
        };
        let rules: Vec<AuthoredRule> = fresh.iter().map(PendingCandidate::authored_rule).collect();
        let correlation = format!("auto-rules-auto-{}", unix_ms(now));
        match author.author(
            sid,
            &AutoRuleReason::SiteCompanion,
            &rules,
            now,
            &correlation,
        ) {
            Ok(count) => {
                self.remember_authored(sid, fresh);
                if count > 0 {
                    tracing::info!(
                        target: "nrr::auto-rules",
                        msg_key = "autorules-ledger-auto-added",
                        sid = %sid,
                        added = count,
                        anchor = %top_anchor(fresh),
                        "added addresses a routed site needs to the user's own rules (auto mode)",
                    );
                }
                count
            }
            Err(e) => {
                tracing::warn!(
                    target: "nrr::auto-rules",
                    msg_key = "autorules-ledger-auto-add-failed",
                    sid = %sid,
                    code = %e.code,
                    anchor = %top_anchor(fresh),
                    error = %e.message,
                    "could not add discovered addresses automatically",
                );
                0
            }
        }
    }

    /// Emits `AutoRuleCandidatesChanged` unless the debounce says otherwise.
    /// `force` bypasses the growth check for the informational `auto`-mode
    /// event, which reports work already done rather than an offer.
    pub(super) fn publish(
        &self,
        sid: &str,
        pending: u64,
        offered: &[PendingCandidate],
        force: bool,
        now: SystemTime,
    ) -> bool {
        let Some(bus) = self.events.as_ref() else {
            for candidate in offered {
                self.record_candidate_discovery(
                    sid,
                    &candidate.dto,
                    DiscoveryDecision::new("notice", "deferred", "no-subscriber"),
                    now,
                );
            }
            return false;
        };
        // A subscription starts at the bus's current head, so a push sent
        // before the tray connected reaches nobody — while the record below
        // would mark the offer announced for good. The service and the tray
        // start together, and the service wins that race routinely.
        // Announcing means having had an audience.
        if !bus.has_subscriber_for(sid) {
            for candidate in offered {
                self.record_candidate_discovery(
                    sid,
                    &candidate.dto,
                    DiscoveryDecision::new("notice", "deferred", "no-subscriber"),
                    now,
                );
            }
            tracing::debug!(
                target: "nrr::auto-rules",
                sid = %sid,
                offered = offered.len(),
                "nothing is listening yet — the offer keeps its news for the next tick",
            );
            return false;
        }
        let mut states = self.publish_state.lock().unwrap_or_else(|p| p.into_inner());
        cap_publish_states(&mut states, sid);
        let state = states.entry(sid.to_string()).or_default();
        let audience = bus.subscriber_ids_for(sid);
        if state.audience != audience {
            state.announced.retain(|id| state.delivered.contains(id));
            state.in_flight.clear();
            state.audience = audience;
        }
        state.in_flight.retain(|_, at| {
            now.duration_since(*at)
                .is_ok_and(|age| age < Duration::from_secs(60))
        });
        state
            .announced
            .retain(|id| state.delivered.contains(id) || state.in_flight.contains_key(id));
        let unseen: Vec<&PendingCandidate> = offered
            .iter()
            .filter(|c| !state.announced.contains(&c.dto.id))
            .collect();
        if !force && unseen.is_empty() {
            return false;
        }
        // A clock that went backwards reads as "ready" rather than muting the
        // tray until wall time catches up.
        let quiet_enough = state.announced_at.is_none_or(|at| {
            now.duration_since(at)
                .map_or(true, |since| since >= PUBLISH_MIN_INTERVAL)
        });
        if !quiet_enough {
            drop(states);
            for candidate in offered {
                self.record_candidate_discovery(
                    sid,
                    &candidate.dto,
                    DiscoveryDecision::new("notice", "deferred", "notification-pacing"),
                    now,
                );
            }
            return false;
        }
        // Name the site whose suggestions the user has not seen yet.
        let anchor_source: Vec<PendingCandidate> = if unseen.is_empty() {
            offered.to_vec()
        } else {
            unseen.into_iter().cloned().collect()
        };
        // Forget ids no longer on offer (accepted, dismissed, evicted) so the
        // set tracks the live offer instead of growing all session.
        let live: HashSet<&str> = offered.iter().map(|c| c.dto.id.as_str()).collect();
        state.announced.retain(|id| live.contains(id.as_str()));
        state.delivered.retain(|id| live.contains(id.as_str()));
        state.in_flight.retain(|id, _| live.contains(id.as_str()));
        for candidate in offered {
            if !state.delivered.contains(&candidate.dto.id) {
                state.in_flight.insert(candidate.dto.id.clone(), now);
            }
        }
        state
            .announced
            .extend(offered.iter().map(|c| c.dto.id.clone()));
        state.announced_at = Some(now);
        state.told_count = Some(pending);
        drop(states);
        bus.publish_for(
            sid,
            StatusUpdateEvent::AutoRuleCandidatesChanged {
                sid: sid.to_string(),
                pending_count: pending,
                top_anchor: top_anchor(&anchor_source),
                announces: !force,
            },
        );
        for candidate in offered {
            self.log_candidate_provenance(sid, &candidate.dto);
            self.record_candidate_discovery(
                sid,
                &candidate.dto,
                DiscoveryDecision::new("notice", "deferred", "awaiting-client"),
                now,
            );
        }
        true
    }

    /// Tells `sid`'s clients the inbox count when it differs from the last one
    /// they heard. No notice rides on it, so no debounce: at most one push per
    /// change, and none while nobody listens (a client reads the list when it
    /// connects).
    pub(super) fn publish_count(&self, sid: &str, pending: u64) {
        let Some(bus) = self.events.as_ref() else {
            return;
        };
        if !bus.has_subscriber_for(sid) {
            return;
        }
        {
            let mut states = self.publish_state.lock().unwrap_or_else(|p| p.into_inner());
            cap_publish_states(&mut states, sid);
            let state = states.entry(sid.to_string()).or_default();
            if state.told_count == Some(pending) {
                return;
            }
            state.told_count = Some(pending);
        }
        bus.publish_for(
            sid,
            StatusUpdateEvent::AutoRuleCandidatesChanged {
                sid: sid.to_string(),
                pending_count: pending,
                top_anchor: String::new(),
                announces: false,
            },
        );
    }
}

impl crate::principal_reset::PrincipalStateHolder for AutoRulesEngine {
    fn forget_principal(&self, sid: &str) {
        self.forget_everything_of(sid);
    }

    fn forget_everyone(&self) {
        self.http_primary
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        let mut sids: HashSet<String> = HashSet::new();
        sids.extend(
            self.ledgers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .keys()
                .cloned(),
        );
        sids.extend(
            self.pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .keys()
                .cloned(),
        );
        sids.extend(
            self.dismissed
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .keys()
                .cloned(),
        );
        sids.extend(
            self.verify
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .keys()
                .cloned(),
        );
        for sid in sids {
            self.forget_everything_of(&sid);
        }
        let mut states = self.publish_state.lock().unwrap_or_else(|p| p.into_inner());
        states.clear();
        self.discovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .forget_everyone();
    }
}
