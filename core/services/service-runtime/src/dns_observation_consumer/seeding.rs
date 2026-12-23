//! Filling the cache from sources other than live traffic: the OS resolver
//! cache at boot, and reverse-confirmed names learned from blocked connections.

use super::*;

impl DnsObservationConsumer {
    /// Cache existing rule resolutions without network queries; keep other names diagnostic.
    /// Shared OS cache entries carry no user's visit attribution.
    pub fn seed_from_os_cache(&self, now: SystemTime) -> ConsumeSummary {
        let mut summary = ConsumeSummary::default();
        // The OS cache has no requester identity. It cannot populate a user's
        // partition when principal-scoped enforcement is enabled.
        if self.principal_cache {
            return summary;
        }
        let books = self.present_rule_books();
        if books.is_empty() {
            return summary;
        }
        let diagnostic_budget = std::sync::atomic::AtomicUsize::new(0);
        let in_rules = |name: &str| {
            books
                .iter()
                .any(|b| rule_set_matches(name, &b.primary) || rule_set_matches(name, &b.secondary))
                || (self.observed_names.is_some()
                    && diagnostic_budget.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        < crate::recent_rule_addresses::MAX_ENTRIES)
        };
        let entries = match self.dns_cache_read.read_resolver_cache_matching(&in_rules) {
            Ok(e) => e,
            Err(e) => {
                tracing::debug!(
                    target: "nrr::dns-observe",
                    error = %e,
                    "OS resolver-cache read failed — skipping seed this tick",
                );
                return summary;
            }
        };
        for mut entry in entries {
            entry.addresses.retain(|ip| !is_non_routable(ip));
            if entry.addresses.is_empty() {
                continue;
            }
            if let Some(names) = &self.observed_names {
                names.record(
                    &entry.canonical_hostname,
                    &crate::dns_wire::only_v4(&entry.addresses),
                );
            }
            let matches = books.iter().any(|book| {
                rule_set_matches(&entry.canonical_hostname, &book.primary)
                    || rule_set_matches(&entry.canonical_hostname, &book.secondary)
            });
            if !matches {
                continue;
            }
            self.upsert_counted(
                &entry.canonical_hostname,
                entry.addresses,
                now,
                StorageResolutionSource::OsCacheSeed,
                &mut summary,
            );
        }
        if summary.matched > 0 {
            tracing::info!(
                target: "nrr::dns-observe",
                msg_key = "dnsobs-os-cache-seeded",
                matched = summary.matched,
                refreshed = summary.refreshed,
                ignored = summary.ignored,
                "seeded FQDN cache from OS resolver cache (rule-matching hosts the observer missed)",
            );
        }
        summary
    }

    /// cache an FCrDNS-confirmed
    /// `(hostname, addresses)` fact learned from an NRR block drop. Same keep-logic
    /// as [`seed_from_os_cache`](Self::seed_from_os_cache): active-SID gate,
    /// active-rules match (primary OR secondary), `is_non_routable_v4` filter —
    /// but recorded with source [`StorageResolutionSource::ReverseConfirmed`] so
    /// diagnostics distinguish it. Returns `true` iff the host matched a rule and
    /// was cached (the [`crate::fcrdns_learner::ConfirmedHostSink`] contract). The
    /// caller has ALREADY forward-confirmed the name against the dropped IP; this
    /// only applies the rule gate + upsert.
    pub fn learn_reverse_confirmed(
        &self,
        hostname: &str,
        addresses: &[Ipv4Addr],
        now: SystemTime,
    ) -> bool {
        // A dropped address alone does not establish a DNS request owner.
        if self.principal_cache {
            return false;
        }
        let books = self.present_rule_books();
        if books.is_empty() {
            return false;
        }
        let routable: Vec<Ipv4Addr> = addresses
            .iter()
            .copied()
            .filter(|ip| !is_non_routable_v4(ip))
            .collect();
        if routable.is_empty() {
            return false;
        }
        let in_primary = books
            .iter()
            .any(|book| rule_set_matches(hostname, &book.primary));
        let in_secondary = books
            .iter()
            .any(|book| rule_set_matches(hostname, &book.secondary));
        if !in_primary && !in_secondary {
            return false;
        }
        // A name the user routes over the PRIMARY, found on an address the
        // kill-switch has pinned to the secondary, is the shared-IP census's
        // subject — it just arrived by reverse lookup instead of by watching a
        // query. Without this the census can only learn from resolutions we
        // saw, so a browser on DoH keeps the address pinned and keeps getting
        // blocked: exactly the "search.example is in my primary rules and still
        // will not open" report. A suffix rule (`*.search.example`) has no address
        // of its own to seed, which is why the drop is the only evidence there
        // will ever be.
        if in_primary && !in_secondary {
            // Reaching here means a main-route rule claims this host, which is
            // exactly what `primary_ruled` records.
            for ip in &routable {
                self.record_direct_tenant(hostname, *ip, now, true);
            }
        }
        // Memo gate: only pairs not confirmed within the TTL survive. Without
        // this a blocked burst re-learns the same facts per drop and each
        // acceptance re-arms a reconcile.
        let novel = self.note_reverse_confirmed(hostname, &routable, now);
        if novel.is_empty() {
            return false;
        }
        let kept = self.upsert(
            hostname,
            novel.iter().copied().map(IpAddr::V4),
            now,
            StorageResolutionSource::ReverseConfirmed,
        );
        if kept {
            tracing::info!(
                target: "nrr::dns-observe",
                msg_key = "dnsobs-reverse-confirmed-rule-host-cached",
                hostname = %hostname,
                addresses = novel.len(),
                "cached a reverse-confirmed rule host learned from an NRR drop (browser-cache/DoH blind spot)",
            );
        }
        kept
    }

    /// The rule books of every present principal that has one.
    fn present_rule_books(&self) -> Vec<nrr_domain::canonical::CanonicalRuleBook> {
        self.principals()
            .iter()
            .filter_map(|sid| self.rules_provider.active_rules_for(sid))
            .map(|snapshot| snapshot.rule_book)
            .collect()
    }

    /// Filter `addresses` down to the pairs not seen within
    /// [`REVERSE_CONFIRM_MEMO_TTL`], recording the survivors at `now`. Expired
    /// entries are pruned on the way; a memo past
    /// [`REVERSE_CONFIRM_MEMO_MAX`] is dropped wholesale rather than managed.
    fn note_reverse_confirmed(
        &self,
        hostname: &str,
        addresses: &[Ipv4Addr],
        now: SystemTime,
    ) -> Vec<Ipv4Addr> {
        let mut memo = self
            .reverse_confirm_memo
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        memo.retain(|_, seen_at| {
            now.duration_since(*seen_at)
                .map_or(true, |age| age < REVERSE_CONFIRM_MEMO_TTL)
        });
        if memo.len() > REVERSE_CONFIRM_MEMO_MAX {
            memo.clear();
        }
        // After the retain pass every surviving entry is fresh, so a present
        // key means "confirmed within the TTL" — only absent keys are novel.
        addresses
            .iter()
            .copied()
            .filter(|ip| memo.insert((hostname.to_string(), *ip), now).is_none())
            .collect()
    }
}
