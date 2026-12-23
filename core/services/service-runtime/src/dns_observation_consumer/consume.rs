//! One observed resolution, folded into everything that depends on it.
//!
//! This is the hot path — it runs per DNS answer — so every branch here is
//! either a map lookup or a decision already made elsewhere.

use super::*;

impl DnsObservationConsumer {
    /// Consume a batch of observations: cache the ones matching an active
    /// rule, discard the rest. No active user / no rules → nothing matches.
    pub fn consume(&self, observations: &[DnsObservation], now: SystemTime) -> ConsumeSummary {
        if observations.is_empty() {
            return ConsumeSummary::default();
        }
        let principals = self.principals();
        let Some((lead, others)) = principals.split_first() else {
            // No routing-active user → nothing to enforce.
            return ConsumeSummary {
                ignored: observations.len() as u32,
                ..ConsumeSummary::default()
            };
        };
        if others.is_empty() && !self.principal_cache {
            return self.consume_for(lead, observations, now, None);
        }
        // With several users served, only a lookup known to be the lead's
        // teaches the lead: a suggestion built from another user's browsing
        // would show one user where the other went.
        let mut kept = vec![false; observations.len()];
        let mut summary = self.consume_for(lead, observations, now, Some(&mut kept));
        for sid in others {
            self.keep_rule_hosts_for(sid, observations, now, &mut kept, &mut summary);
        }
        summary
    }

    /// Another signed-in user's share of a batch: the hosts their rules name
    /// go into the cache their routes are built from. Collateral and learning
    /// stay with the lead principal — both feed machine-wide state once.
    fn keep_rule_hosts_for(
        &self,
        sid: &str,
        observations: &[DnsObservation],
        now: SystemTime,
        kept: &mut [bool],
        summary: &mut ConsumeSummary,
    ) {
        let Some(snapshot) = self.rules_provider.active_rules_for(sid) else {
            return;
        };
        for (index, obs) in observations.iter().enumerate() {
            if kept[index]
                || !obs
                    .owner
                    .as_deref()
                    .is_some_and(|owner| owner.eq_ignore_ascii_case(sid))
                || answers_nothing(obs)
            {
                continue;
            }
            if !obs
                .hostname
                .split('.')
                .all(|label| nrr_shared::dns_name::is_learnable_label(label.as_bytes()))
            {
                continue;
            }
            let routable: Vec<Ipv4Addr> = obs
                .ipv4s
                .iter()
                .copied()
                .filter(|ip| !is_non_routable_v4(ip))
                .collect();
            if routable.is_empty() && routable_v6(obs).next().is_none() {
                continue;
            }
            if rule_set_matches(&obs.hostname, &snapshot.rule_book.secondary)
                || rule_set_matches(&obs.hostname, &snapshot.rule_book.primary)
            {
                kept[index] = true;
                summary.ignored = summary.ignored.saturating_sub(1);
                self.upsert_counted_for(
                    self.principal_cache.then_some(sid),
                    &obs.hostname,
                    routable
                        .iter()
                        .copied()
                        .map(IpAddr::V4)
                        .chain(routable_v6(obs)),
                    now,
                    StorageResolutionSource::Dns,
                    summary,
                );
                if crate::any_zone_sites::opens_a_zone(&snapshot.rule_book, &obs.hostname) {
                    crate::any_zone_sites::note_new_zone();
                }
            }
        }
    }

    /// The full treatment of a batch for `sid`. `kept`, when given, marks each
    /// observation cached for `sid`, so another principal's pass skips it; it
    /// also means several users are served, and then only an observation
    /// owned by `sid` feeds `sid`'s learning and suggestions.
    fn consume_for(
        &self,
        sid: &str,
        observations: &[DnsObservation],
        now: SystemTime,
        mut kept: Option<&mut Vec<bool>>,
    ) -> ConsumeSummary {
        let mut summary = ConsumeSummary::default();
        let sid = sid.to_string();
        let Some(snapshot) = self.rules_provider.active_rules_for(&sid) else {
            summary.ignored = observations.len() as u32;
            return summary;
        };

        // Built lazily (only when a non-secondary host appears) and once per
        // batch — maps every IPv4 a secondary rule currently routes out the
        // secondary link → the rule host that owns it.
        let mut secondary_owners: Option<HashMap<Ipv4Addr, String>> = None;
        // Secondary usability, read lazily (the gated resolve
        // enumerates adapters) and at most once per batch, mirroring how the
        // conn-observe consumer reads its egress context once per batch.
        let mut secondary_usable_memo: Option<bool> = None;
        // Open the companion-learning batch ONCE for the whole
        // drain. The engine's mutex is taken here rather than per observation,
        // and a principal whose `auto_rules_mode` is `off` yields `None` so the
        // loop below does no learning work at all.
        let mut learning = self
            .auto_rules
            .as_ref()
            .and_then(|engine| engine.begin_batch(&sid));
        // One instant for the whole drain, plus the observation's position in
        // it. The observations carry no timestamps of their own, and stamping
        // them all identically made "which anchor was active most recently" a
        // tie that the ledger broke alphabetically — a companion fetched while
        // one site loaded could be filed under another that merely happened to
        // sort later. The order in the drain IS the order they were resolved.
        let batch_ms = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // Both address-less cases below are steady states, not events: under
        // Mode B every rule host is answered from our own pool on every
        // resolution, and a hosts-file pin never stops being pinned. One line
        // each per observation made them 10% of a verbose session, so the drain
        // counts them and says it once at the end.
        let mut fake_intercepted: BTreeSet<&str> = BTreeSet::new();
        let mut loopback_pinned: BTreeSet<&str> = BTreeSet::new();
        let several_served = kept.is_some();
        for (index, obs) in observations.iter().enumerate() {
            // A matching rule does not establish who made the request. When
            // several principals are served, never assign an unknown or
            // another principal's observation to this principal's rules.
            if several_served
                && !obs
                    .owner
                    .as_deref()
                    .is_some_and(|owner| owner.eq_ignore_ascii_case(&sid))
            {
                summary.ignored = summary.ignored.saturating_add(1);
                continue;
            }
            if answers_nothing(obs) {
                continue;
            }
            let teaches = !several_served
                || obs
                    .owner
                    .as_deref()
                    .is_some_and(|owner| owner.eq_ignore_ascii_case(&sid));
            // Every source lands here, ETW strings included: a name with
            // markup in it never reaches the cache or a screen that lists it.
            if !obs
                .hostname
                .split('.')
                .all(|label| nrr_shared::dns_name::is_learnable_label(label.as_bytes()))
            {
                summary.ignored += 1;
                continue;
            }
            // Drop non-routable IPs (loopback/unspecified) before anything
            // else touches this observation. An ad-blocking hosts file pins
            // ad/tracker domains to 127.0.0.1 / 0.0.0.0; such a mapping must
            // never enter the FQDN cache, become a /32 route, or be flagged
            // as collateral (real logs: `app.example → 127.0.0.1`). If nothing
            // routable remains the ADDRESS is inert; whether the observation
            // itself still means something is decided just below.
            let routable: Vec<Ipv4Addr> = obs
                .ipv4s
                .iter()
                .copied()
                .filter(|ip| !is_non_routable_v4(ip))
                .collect();
            if routable.is_empty() && routable_v6(obs).next().is_none() {
                // Two very different reasons the address list can vanish, and
                // they must not be conflated. Under Mode B our own resolver
                // answers a rule host with a fake-pool address, so the ONLY
                // thing missing is a real address — the resolution itself is
                // genuine evidence that the user is on that site. Discarding it
                // silently starved companion learning of every anchor (observed
                // : 24 minutes of Mode B, zero anchors). A real
                // loopback/unspecified pin carries no such meaning: an
                // ad-blocking hosts file made it up, so it must keep going
                // nowhere — not into the cache, not into a route, and never
                // into a suggestion.
                if contains_fake_pool_addr(observed_addresses(obs)) {
                    // Name-only learning: no address is passed on, so nothing
                    // virtual can reach the cache, a /32, or the census. The
                    // rule match runs only when a principal actually collects
                    // (`learning` is `None` when the mode is off), so this costs
                    // nothing on the default path.
                    if let Some(batch) = learning.as_mut().filter(|_| teaches) {
                        let secondary =
                            rule_set_match_origin(&obs.hostname, &snapshot.rule_book.secondary);
                        let primary =
                            rule_set_match_origin(&obs.hostname, &snapshot.rule_book.primary);
                        batch.observe(
                            batch_ms.saturating_add(index as u64),
                            &obs.hostname,
                            crate::auto_rules::AutoRulesEngine::classify_in_book(
                                &obs.hostname,
                                &snapshot.rule_book,
                                primary,
                                secondary,
                            ),
                        );
                    }
                    fake_intercepted.insert(obs.hostname.as_str());
                } else {
                    loopback_pinned.insert(obs.hostname.as_str());
                }
                continue;
            }
            // The main link answered, and nothing in the answer can be
            // reached — a filtering provider standing a placeholder in for the
            // site. That is not a companion signal (nobody pulled this host);
            // it is the host saying the main link cannot carry it, which is
            // exactly the case the user otherwise has to diagnose and add by
            // hand. The engine applies its own exclusions, and the main-link
            // probe still gets to disagree before the user is asked.
            if teaches && crate::dns_address_sanity::is_provider_placeholder_answer(&obs.ipv4s) {
                // Parked, not offered: the same answer goes to a name a page
                // prefetched and to one the user opened, and only the second
                // one is followed by a connection. See
                // [`crate::placeholder_waitlist`].
                tracing::debug!(
                    target: "nrr::auto-rules",
                    host = %obs.hostname,
                    addresses = ?obs.ipv4s,
                    "the answer for this host is a provider placeholder",
                );
                let parked = crate::placeholder_waitlist::global_placeholder_waitlist().note(
                    &obs.hostname,
                    &obs.ipv4s,
                    crate::conn_observation_consumer::now_unix_ms(),
                );
                tracing::debug!(
                    target: "nrr::auto-rules",
                    host = %obs.hostname,
                    outcome = ?parked,
                    "placeholder answer parked",
                );
                match parked {
                    // Nothing observes connections here, so the answer stands
                    // on its own, as it did before this gate existed.
                    crate::placeholder_waitlist::Parked::ConfirmationUnavailable => {
                        if let Some(engine) = self.auto_rules.as_ref() {
                            engine.note_placeholder_answer_host(&sid, &obs.hostname, now);
                        }
                    }
                    // The connection was seen first: confirmed already.
                    crate::placeholder_waitlist::Parked::AlreadyInUse(host) => {
                        if let Some(engine) = self.auto_rules.as_ref() {
                            engine.note_placeholder_answer_host(&sid, &host, now);
                        }
                    }
                    crate::placeholder_waitlist::Parked::Waiting => {}
                }
            }
            let secondary = rule_set_match_origin(&obs.hostname, &snapshot.rule_book.secondary);
            let primary = rule_set_match_origin(&obs.hostname, &snapshot.rule_book.primary);
            let (in_primary, in_secondary) = (primary.matched, secondary.matched);
            // Feed companion learning BEFORE the keep/discard branch below: a
            // hostname that matches no rule is discarded from the cache by
            // design, and those discarded names are exactly the ones a routed
            // site may be missing. Reuses the two match results just computed,
            // so learning adds no matching work. Hosts pinned to loopback by an
            // ad-blocking hosts file never reach here (the `routable` filter
            // above already dropped them) and so can never be suggested.
            if let Some(batch) = learning.as_mut().filter(|_| teaches) {
                batch.observe(
                    batch_ms.saturating_add(index as u64),
                    &obs.hostname,
                    crate::auto_rules::AutoRulesEngine::classify_in_book(
                        &obs.hostname,
                        &snapshot.rule_book,
                        primary,
                        secondary,
                    ),
                );
            }
            if in_primary || in_secondary {
                if let Some(kept) = kept.as_deref_mut() {
                    kept[index] = true;
                }
                if let Some(engine) = self.auto_rules.as_ref().filter(|_| teaches) {
                    engine.note_verify_candidate(&sid, &obs.hostname, &routable);
                }
                self.upsert_counted_for(
                    self.principal_cache.then_some(sid.as_str()),
                    &obs.hostname,
                    routable
                        .iter()
                        .copied()
                        .map(IpAddr::V4)
                        .chain(routable_v6(obs)),
                    now,
                    StorageResolutionSource::Dns,
                    &mut summary,
                );
                // Cached first, so the rebuilt book finds the new zone.
                if crate::any_zone_sites::opens_a_zone(&snapshot.rule_book, &obs.hostname) {
                    crate::any_zone_sites::note_new_zone();
                }
                if in_secondary && !self.principal_cache {
                    self.note_earlier_tenants(&obs.hostname, &routable, &snapshot.rule_book, now);
                }
            } else {
                summary.ignored = summary.ignored.saturating_add(1);
            }
            if let Some(names) = &self.observed_names {
                if let Some(owner) = obs.owner.as_deref() {
                    names.record_for(owner, &obs.hostname, &routable);
                } else {
                    names.record(&obs.hostname, &routable);
                }
            }
            // Collateral: a host that should egress the PRIMARY link (matches
            // a primary rule, or no rule at all) yet resolves to an IP a
            // SECONDARY rule already routes out the secondary/VPN link. The
            // secondary rule's `/32` is more specific than our primary
            // counter-overlay, so this host silently rides the secondary
            // route — IP-level routing cannot separate two hostnames sharing
            // one IP. Pure-secondary hosts are skipped (they belong there).
            if !in_secondary && !self.principal_cache {
                let owners = secondary_owners.get_or_insert_with(|| {
                    build_secondary_ip_owners(
                        &snapshot.rule_book.secondary,
                        self.fqdn_lookup.as_ref(),
                    )
                });
                for ip in &routable {
                    let Some(owner) = owners.get(ip) else {
                        continue;
                    };
                    if owner == &obs.hostname {
                        continue;
                    }
                    // record this direct (non-secondary) host
                    // as a co-tenant of the shared IP so the shared-IP policy can
                    // count `direct_on_ip`. Idempotent upsert; done every
                    // observation (refreshes recency), independent of the
                    // once-per-lifetime WARN dedup below.
                    //
                    // A tenant a MAIN-route rule claims is recorded as such:
                    // pinning its address to the additional route cannot divert
                    // it there, because the user's own rule sends it the other
                    // way — the two orders cancel and the host dies instead.
                    let book = &snapshot.rule_book;
                    let primary_ruled =
                        match_specificity(&obs.hostname, &book.primary, book).is_some();
                    self.record_direct_tenant(&obs.hostname, *ip, now, primary_ruled);
                    if self.note_collateral_once(&obs.hostname, *ip) {
                        summary.collateral = summary.collateral.saturating_add(1);
                        // While the secondary is UNUSABLE
                        // (unresolved / probe-dead / block-all armed) the
                        // shared IP is NOT pinned to it: the compile side skips
                        // the pin (see `secondary_ip_policy` + the orchestrator
                        // exemption sets), so the direct host stays on the
                        // primary link. Say so at info instead of warning that
                        // it "egresses the secondary" — during the
                        // run that WARN described a pin onto a dead link while
                        // the host was actually being blocked to death.
                        let secondary_usable =
                            *secondary_usable_memo.get_or_insert_with(|| (self.secondary_usable)());
                        if !secondary_usable {
                            tracing::info!(
                                target: "nrr::dns-observe",
                                msg_key = "dnsobs-collateral-pin-skipped-secondary-unusable",
                                direct_host = %obs.hostname,
                                shared_ip = %ip,
                                secondary_rule_host = %owner,
                                "collateral pin skipped — secondary unusable: the shared IP is not pinned to a link that cannot carry traffic, so this direct host stays on the primary; the pin re-arms on the next observation/reconcile once the secondary recovers",
                            );
                        }
                        // While fake-IP is live the collateral is being steered
                        // onto the primary by name (a virtual address), so the
                        // shared IP no longer forces this host out the secondary
                        // link — downgrade the WARN to a debug line.
                        else if (self.fake_ip_running)() {
                            tracing::debug!(
                                target: "nrr::dns-observe",
                                direct_host = %obs.hostname,
                                shared_ip = %ip,
                                secondary_rule_host = %owner,
                                "collateral shared IP detected, but fake-IP is live and steers this host onto the primary by name — no action needed",
                            );
                        } else {
                            tracing::warn!(
                                target: "nrr::dns-observe",
                                msg_key = "direct-host-shares-secondary-ip",
                                direct_host = %obs.hostname,
                                shared_ip = %ip,
                                secondary_rule_host = %owner,
                                "collateral: a direct host shares its IP with a secondary rule, so it egresses the secondary (VPN) link, not the primary. IP routing cannot separate two hostnames on one IP — narrow the secondary rule or use per-host routing.",
                            );
                        }
                    }
                }
            }
        }
        if !fake_intercepted.is_empty() {
            tracing::debug!(
                target: "nrr::dns-observe",
                hosts = %name_sample(&fake_intercepted),
                distinct = fake_intercepted.len(),
                "observations answered from our own fake-IP pool (Mode B interception) — no real address to cache or route",
            );
        }
        if !loopback_pinned.is_empty() {
            tracing::debug!(
                target: "nrr::dns-observe",
                hosts = %name_sample(&loopback_pinned),
                distinct = loopback_pinned.len(),
                "observations pinned to loopback/unspecified (hosts file?) — not cached or routed",
            );
        }
        summary
    }
}

fn answers_nothing(obs: &DnsObservation) -> bool {
    obs.ipv4s.is_empty() && obs.ipv6s.is_empty()
}

/// Every address of the answer, both families.
fn observed_addresses(obs: &DnsObservation) -> impl Iterator<Item = IpAddr> + '_ {
    let v4 = obs.ipv4s.iter().copied().map(IpAddr::V4);
    v4.chain(obs.ipv6s.iter().copied().map(IpAddr::V6))
}

/// The IPv6 addresses of the answer worth caching. They feed the cache only:
/// the shared-IP census, collateral and the placeholder check are IPv4-keyed,
/// and the planner's IPv6 guard decides where a cached one is used.
fn routable_v6(obs: &DnsObservation) -> impl Iterator<Item = IpAddr> + '_ {
    obs.ipv6s
        .iter()
        .copied()
        .map(IpAddr::V6)
        .filter(|ip| !is_non_routable(ip))
}
