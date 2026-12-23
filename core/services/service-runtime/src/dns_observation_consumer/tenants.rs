//! Who owns an address: recording a direct tenant, forgetting one, and the
//! counted upserts that keep the cache honest about how many names share an IP.

use super::*;

impl DnsObservationConsumer {
    /// `true` the first time a `(direct_host, ip)` collateral pair is seen,
    /// `false` on repeats — the observe tick re-sees the same resolutions
    /// every few seconds, so this keeps the WARN to one line per pair.
    pub(super) fn note_collateral_once(&self, direct_host: &str, ip: Ipv4Addr) -> bool {
        self.collateral_warned
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .observe(format!("{direct_host}|{ip}"))
            .is_new
    }

    fn is_pending_companion(&self, hostname: &str) -> bool {
        self.auto_rules
            .as_ref()
            .is_some_and(|e| e.covers_pending_secondary_host(hostname))
    }

    /// Drop `hostname` from the shared-IP census, once per process. The
    /// once-only guard is not an optimisation: this runs on the observe tick,
    /// which sees the same host every few seconds while a page is open.
    fn forget_direct_tenant(&self, hostname: &str) {
        {
            let Ok(mut purged) = self.census_purged.lock() else {
                return;
            };
            if !purged.observe(hostname.to_ascii_lowercase()).is_new {
                return;
            }
        }
        let Ok(guard) = self.cache.lock() else {
            return;
        };
        match guard.forget_shared_ip_direct_host(hostname) {
            Ok(0) => {}
            Ok(rows) => tracing::info!(
                target: "nrr::dns-observe",
                msg_key = "dnsobs-direct-tenant-forgotten-pending-companion",
                host = %hostname,
                rows,
                "host is a parked suggestion for the additional route — dropped it from the shared-IP census so its addresses stay pinned there",
            ),
            Err(e) => tracing::debug!(
                target: "nrr::dns-observe",
                error = %e,
                "shared-IP census purge failed (heuristic only)",
            ),
        }
    }

    /// persist a `(direct_host, shared_ip)` observation to the
    /// shared-IP census so the codegen's shared-IP policy can count
    /// `direct_on_ip`. Best-effort: a census write failure never blocks the
    /// observe path (it only weakens the heuristic, never routing correctness).
    pub(super) fn record_direct_tenant(
        &self,
        direct_host: &str,
        ip: Ipv4Addr,
        now: SystemTime,
        primary_ruled: bool,
    ) {
        // A host already parked as a suggestion for the additional route is NOT
        // a direct tenant, whatever it looks like from here: we suspect it is
        // part of a site the user routes there. Counting it as one marks its
        // addresses "shared" and the smart kill-switch then exempts them from
        // pinning, so the host takes the default route — the CDN of a routed
        // site loading over the primary, which is the page that "opens but has
        // no pictures". Rows written before the suggestion existed are dropped
        // once, here, rather than left to age out.
        if self.is_pending_companion(direct_host) {
            self.forget_direct_tenant(direct_host);
            return;
        }
        let now_ms = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let guard = match self.cache.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if let Err(e) = guard.record_shared_ip_direct_host(ip, direct_host, now_ms, primary_ruled) {
            tracing::debug!(
                target: "nrr::dns-observe",
                error = %e,
                "record shared-IP direct-host census failed (heuristic only)",
            );
        }
    }

    /// The direct tenants an address of the additional route's `rule_host`
    /// had before the rule host arrived. The collateral path records a
    /// tenant seen AFTER; this is the same record for one seen first, so the
    /// order of two lookups a page controls cannot decide whether a direct
    /// site rides the tunnel. A name the rules now cover is no bystander.
    /// One in-memory lookup per address; a store write only on a hit.
    pub(super) fn note_earlier_tenants(
        &self,
        rule_host: &str,
        addresses: &[Ipv4Addr],
        book: &nrr_domain::canonical::CanonicalRuleBook,
        now: SystemTime,
    ) {
        let Some(names) = self.observed_names.as_ref() else {
            return;
        };
        for ip in addresses {
            let Some(earlier) = names.lookup(*ip) else {
                continue;
            };
            if earlier.eq_ignore_ascii_case(rule_host)
                || rule_set_matches(&earlier, &book.secondary)
                || rule_set_matches(&earlier, &book.primary)
            {
                continue;
            }
            self.record_direct_tenant(&earlier, *ip, now, false);
        }
    }

    /// Upsert + classify: `matched` only when the ENFORCEABLE address set for
    /// `hostname` changed, `refreshed` when the write merely renewed recency.
    /// The before/after view is [`FqdnCacheLookup::ips_for_hostname`] — the
    /// same confirmation-window read the codegen consumes — so "changed" means
    /// exactly "the next recompute would derive something different". Both
    /// families count: the codegen reads both, under the IPv6 guard.
    pub(super) fn upsert_counted(
        &self,
        hostname: &str,
        ips: impl IntoIterator<Item = IpAddr>,
        now: SystemTime,
        source: StorageResolutionSource,
        summary: &mut ConsumeSummary,
    ) {
        self.upsert_counted_for(None, hostname, ips, now, source, summary);
    }

    pub(super) fn upsert_counted_for(
        &self,
        principal: Option<&str>,
        hostname: &str,
        ips: impl IntoIterator<Item = IpAddr>,
        now: SystemTime,
        source: StorageResolutionSource,
        summary: &mut ConsumeSummary,
    ) {
        // DNS and OS-cache answers can contain provider placeholders. Keep
        // their IPv4 address policy here so those addresses cannot become
        // cached resolutions, while the observer can still recognize the
        // signal. Other provenance (notably traffic observation) is not DNS
        // evidence and keeps its own address semantics.
        let filters_dns_answers = matches!(
            &source,
            StorageResolutionSource::Dns | StorageResolutionSource::OsCacheSeed
        );
        let mut ips = ips
            .into_iter()
            .filter(|ip| match ip {
                IpAddr::V4(ip) if filters_dns_answers => {
                    !crate::dns_address_sanity::is_reserved_answer_address_v4(ip)
                }
                _ => true,
            })
            .peekable();
        if ips.peek().is_none() {
            return;
        }
        let current = || -> HashSet<IpAddr> {
            let Some(principal) = principal else {
                return self
                    .fqdn_lookup
                    .ips_for_hostname(hostname)
                    .into_iter()
                    .collect();
            };
            let cutoff = crate::power_resume::process_sleeps().awake_cutoff(
                now,
                crate::fqdn_cache_lookup::ENFORCEMENT_CONFIRMATION_WINDOW,
            );
            let Ok(guard) = self.cache.lock() else {
                return HashSet::new();
            };
            guard
                .resolutions_for(principal, hostname)
                .unwrap_or_default()
                .into_iter()
                .filter(|entry| {
                    crate::fqdn_cache_lookup::confirmed_since(Some(entry.resolved_at), cutoff)
                })
                .flat_map(|entry| {
                    entry.resolved_ips.into_iter().filter(move |ip| {
                        crate::fqdn_cache_lookup::usable_cached_address(*ip, &entry.source)
                    })
                })
                .collect()
        };
        let before = current();
        if !self.upsert_for(principal, hostname, ips, now, source) {
            return;
        }
        let after = current();
        if after == before {
            summary.refreshed = summary.refreshed.saturating_add(1);
        } else {
            summary.matched = summary.matched.saturating_add(1);
        }
    }

    pub(super) fn upsert(
        &self,
        hostname: &str,
        ips: impl IntoIterator<Item = IpAddr>,
        now: SystemTime,
        source: StorageResolutionSource,
    ) -> bool {
        self.upsert_for(None, hostname, ips, now, source)
    }

    fn upsert_for(
        &self,
        principal: Option<&str>,
        hostname: &str,
        ips: impl IntoIterator<Item = IpAddr>,
        now: SystemTime,
        source: StorageResolutionSource,
    ) -> bool {
        let entry = ResolutionEntry {
            canonical_hostname: hostname.to_string(),
            raw_hostname_sample: None,
            resolved_ips: ips.into_iter().collect(),
            ttl_seconds: None,
            source,
            resolved_at: now,
            active_revision_id: None,
        };
        let guard = match self.cache.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let result = match principal {
            Some(principal) => guard.upsert_resolution_for(principal, entry),
            None => guard.upsert_resolution(entry),
        };
        if let Err(e) = result {
            tracing::warn!(
                target: "nrr::dns-observe",
                msg_key = "dnsobs-upsert-failed",
                error = %e,
                "upsert_resolution failed for observed hostname",
            );
            return false;
        }
        true
    }
}
