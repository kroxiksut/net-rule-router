//! Is the additional link actually carrying traffic? The probe, the gate it
//! feeds, and the first-contact route that beats the DNS answer.

use super::*;
use crate::route_codegen::network_routes::NetworkRouteFacts;

mod sampling;
use sampling::{sample_first_contact_egress, EgressSample};

pub(super) use crate::fqdn_cache_lookup::snapshot_or_live;

/// What a pass planned one principal's routes from.
pub(super) struct PlanInputs {
    pub(super) generation: u64,
    pub(super) policy: Option<PerSidPolicySnapshot>,
    pub(super) rule_book: nrr_domain::canonical::CanonicalRuleBook,
    pub(super) book_source: crate::per_sid_orchestrator::BookSource,
    kept_direct: NetworkRouteFacts,
}

impl PlanInputs {
    /// A later observation may add exclusions. Clearing the diagnostic
    /// publication must not erase the ones the active plan was built with.
    fn first_contact_facts(&self, sid: &str) -> NetworkRouteFacts {
        let mut current = crate::kept_direct::published_facts(sid);
        let plan = &self.kept_direct;
        if current != *plan {
            current.lan_segments.extend_from_slice(&plan.lan_segments);
            current
                .foreign_tunnel_routes
                .extend_from_slice(&plan.foreign_tunnel_routes);
            current
                .tunnel_servers
                .extend_from_slice(&plan.tunnel_servers);
        }
        current
    }
}

impl SecondaryRouteCoordinator {
    /// active-probe liveness gate on the SECONDARY only
    /// (never the primary — the real link must never be probed / fail-closed).
    /// If the tunnel next-hop has been UNREACHABLE for the whole configured
    /// window, treat the secondary as unresolved so routes tear down and the
    /// kill-switch fail-closes — even though the adapter still enumerates
    /// Up+IPv4 (the dead-but-Up case route-table inspection can't catch, since
    /// NetRuleRouter owns/mutates the table). Disabled (window 0) → `is_dead` is
    /// always false → returns the raw target unchanged (no behaviour change).
    pub(super) fn gate_secondary_on_liveness(
        &self,
        sid: &str,
        raw: Option<SecondaryRouteTarget>,
    ) -> Option<SecondaryRouteTarget> {
        match raw {
            Some(t)
                if t.gateway.is_some()
                    && self
                        .liveness
                        .is_dead(t.interface_index, crate::boot_clock::BootInstant::now()) =>
            {
                tracing::warn!(
                    target: "nrr::route-coordinator",
                    msg_key = "route-secondary-liveness-dead",
                    sid = %sid,
                    ifindex = t.interface_index,
                    next_hop = ?t.gateway,
                    window_secs = self.liveness.window_secs(),
                    "secondary tunnel next-hop UNREACHABLE for the whole liveness window — treating the secondary as DEAD (kill-switch fail-closed), even though the adapter is still Up+IPv4",
                );
                None
            }
            other => other,
        }
    }

    /// probe each active user's bound secondary tunnel
    /// next-hop and feed the reachability result to the liveness tracker. Driven
    /// by the `secondary-liveness-tick` at a fast cadence while a secondary is
    /// bound. No-op when the feature is disabled (window 0) or no probe is wired.
    /// Uses the RAW resolution (NOT the liveness gate) so a currently-dead tunnel
    /// is still probed and can RECOVER once it answers again.
    pub fn probe_active_secondaries(&self, sids: &[String]) {
        if !self.liveness.enabled() {
            return;
        }
        let Some(probe) = self.reachability_probe.as_ref() else {
            return;
        };
        let infos = match self.adapters_now() {
            Ok(i) => i,
            Err(_) => return,
        };
        // Two users on one tunnel: one echo per tick, not one per user.
        let mut probed_now: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for sid in sids {
            let Some(policy) = self.route_source.load_for_sid(sid) else {
                continue;
            };
            let Some(binding) = policy.secondary.as_ref() else {
                continue;
            };
            match self.resolve_binding_target(
                sid,
                binding,
                policy.primary.as_ref(),
                &infos,
                "secondary",
                None,
            ) {
                Some(SecondaryRouteTarget {
                    gateway: Some(gateway),
                    interface_index,
                    ..
                }) => {
                    // A tunnel adapter that is recreated comes back under a NEW
                    // ifindex, and the liveness window is keyed by index. Left
                    // alone, the old index keeps whatever it had accumulated
                    // (nobody probes it again to clear it), and — worse — the
                    // new index may be one an unrelated adapter already filled
                    // with failures, which would declare a healthy tunnel dead
                    // on its first probe. Same reasoning as the `None` arm
                    // below: a different interface must re-prove its baseline.
                    let replaced = self
                        .probed_ifindex
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(sid.clone(), interface_index);
                    if let Some(old) = replaced.filter(|old| *old != interface_index) {
                        self.liveness.forget(old);
                        self.liveness.forget(interface_index);
                    }
                    // A peerless tunnel (on-link forwarding) has no next-hop to
                    // echo; an echo to 0.0.0.0 would fail every time and declare
                    // a working link dead. Nothing is recorded, so the window
                    // stays empty and the gate stays open.
                    if gateway.is_unspecified() || !probed_now.insert(interface_index) {
                        continue;
                    }
                    let reachable = probe.is_reachable(gateway, LIVENESS_PROBE_TIMEOUT);
                    self.liveness.record(
                        interface_index,
                        reachable,
                        crate::boot_clock::BootInstant::now(),
                    );
                }
                _ => {
                    // The bound secondary is unprobeable right now (adapter
                    // down / no IPv4 / no next-hop — a VPN mid-reconnect).
                    // Whatever failing run was accumulating no longer measures
                    // this tunnel: drop it, or the stale window declares the
                    // adapter DEAD the instant it comes back Up and the
                    // kill-switch fail-closes a freshly-reconnected tunnel.
                    // The interface must re-prove its reachability baseline
                    // after it returns.
                    let forgotten = self
                        .probed_ifindex
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(sid);
                    if let Some(old) = forgotten {
                        self.liveness.forget(old);
                    }
                }
            }
        }
    }

    /// The routes `sid`'s rule book asks for under `resolution`, for a pass:
    /// the book and policy are kept for the first contacts until the next.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn planned_routes(
        &self,
        sid: &str,
        resolution: &RouteResolution,
        stored_policy: Option<&PerSidPolicySnapshot>,
        secondary: &SecondaryRouteTarget,
        rules: &crate::per_sid_orchestrator::SourcedRulesSnapshot,
        cache: &dyn crate::fqdn_cache_lookup::FqdnCacheLookup,
        tunnel_catch_alls: &[(Ipv4Addr, u8)],
        networks: &crate::route_codegen::network_routes::NetworkRouteFacts,
    ) -> crate::route_codegen::RouteCodegenOutput {
        self.pass_inputs.record(
            sid,
            PlanInputs {
                generation: self.enforcement_writes.generation(),
                policy: stored_policy.cloned(),
                rule_book: rules.snapshot.rule_book.clone(),
                book_source: rules.source.clone(),
                kept_direct: NetworkRouteFacts {
                    lan_segments: networks.lan_segments.clone(),
                    foreign_tunnel_routes: networks.foreign_tunnel_routes.clone(),
                    tunnel_servers: networks.tunnel_servers.clone(),
                    ..Default::default()
                },
            },
        );
        self.routes_from(
            resolution,
            stored_policy,
            secondary,
            &rules.snapshot.rule_book,
            cache,
            tunnel_catch_alls,
            networks,
        )
    }

    /// The one lowering a full recompute and a first-contact install share,
    /// so the two cannot disagree about an address.
    #[allow(clippy::too_many_arguments)]
    fn routes_from(
        &self,
        resolution: &RouteResolution,
        stored_policy: Option<&PerSidPolicySnapshot>,
        secondary: &SecondaryRouteTarget,
        rule_book: &nrr_domain::canonical::CanonicalRuleBook,
        cache: &dyn crate::fqdn_cache_lookup::FqdnCacheLookup,
        tunnel_catch_alls: &[(Ipv4Addr, u8)],
        networks: &crate::route_codegen::network_routes::NetworkRouteFacts,
    ) -> crate::route_codegen::RouteCodegenOutput {
        // shared-IP denylist from the same enforcement rule
        // book + live cache, keyed on this SID's policy, so the route table and
        // the WFP set decline the same shared IPs.
        let shared_ip_policy = stored_policy
            .map(|p| p.shared_ip_policy)
            .unwrap_or_default();
        // The arbiter's settings come from the same stored policy: the routes
        // and the filters must arbitrate one address identically.
        let ownership_settings = crate::address_ownership::OwnershipSettings::from_policy(
            stored_policy.is_some_and(|p| p.zone_priority_over_ip),
            stored_policy.is_some_and(|p| p.app_rules_take_all_addresses),
        );
        let denied = crate::secondary_ip_policy::secondary_ip_denylist(
            &rule_book.secondary,
            cache,
            shared_ip_policy,
        );
        crate::route_codegen::generate_routes_with(
            resolution.mode,
            rule_book,
            resolution.primary.as_ref(),
            secondary,
            cache,
            self.app_observations.as_ref(),
            &denied,
            ownership_settings,
            tunnel_catch_alls,
            networks,
            self.network_support,
        )
    }

    /// Record whether `sid`'s pass read the machine (its kept-direct segments
    /// were published) or could not.
    pub(super) fn note_machine_read(&self, sid: &str, read: bool) {
        let mut known = self.machine_read.lock().unwrap_or_else(|p| p.into_inner());
        if read {
            known.insert(sid.to_owned());
        } else {
            known.remove(sid);
        }
    }

    /// Keep the machine reading only for `served`; with an empty slice, nobody's.
    pub(super) fn keep_machine_reads(&self, served: &[String]) {
        self.machine_read
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|sid| served.contains(sid));
    }

    pub(super) fn remember_resolution(&self, sid: &str, resolution: &RouteResolution) {
        let mut last = self
            .last_resolution
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if resolution.secondary.is_some() {
            last.insert(sid.to_string(), *resolution);
        } else {
            last.remove(sid);
        }
    }

    /// Forget the link of every principal whose last pass routed through one of
    /// the interfaces in `gone`: until the next pass resolves it again, a first
    /// contact installs nothing rather than a route through a dead interface.
    pub fn forget_links(&self, gone: &[u32]) {
        if gone.is_empty() {
            return;
        }
        let on_gone = |target: &Option<SecondaryRouteTarget>| {
            target.is_some_and(|t| {
                gone.contains(&t.interface_index)
                    || t.gateway_v6
                        .is_some_and(|hop| gone.contains(&hop.interface_index))
            })
        };
        self.last_resolution
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, r| !on_gone(&r.secondary) && !on_gone(&r.primary));
    }

    /// Routes `addresses` now, the way the next full recompute for `sid` will,
    /// so a rule host's first connect to a new address leaves through the link
    /// its rule names instead of racing that recompute. Plans from the
    /// resolution, book and policy the last recompute used, rechecking
    /// IPv6 link identity and gateway on new IPv6 answers. A rule edited
    /// since waits for the pass the first contact forces. Installs only
    /// the `/32`s the planner asks for these
    /// addresses: one it declines (a shared address, a main-link claim) stays
    /// unrouted, and so does one another signed-in user already routes through
    /// a different link. An IPv6 address gets its `/128` the same way, or
    /// nothing when the link has no v6 next hop — the planner's call, not
    /// this one's. Returns how many of `addresses` now have their route.
    ///
    /// Cost: index reads of the cache rows on `addresses` and a plan over
    /// their hosts, per DNS answer that introduces an address, never per
    /// packet or connection; the plan of the whole cache is the full pass's.
    pub fn route_first_contact(&self, sid: &str, addresses: &[std::net::IpAddr]) -> usize {
        if addresses.is_empty() {
            return 0;
        }
        let Ok(_writer) = self.enforcement_writes.ordinary_within(Duration::ZERO) else {
            return 0;
        };
        let generation = self.enforcement_writes.generation();
        let cached = self.pass_inputs.last(sid);
        if cached
            .as_ref()
            .map_or(generation != 0, |inputs| inputs.generation != generation)
        {
            return 0;
        }
        let Some(mut resolution) = self
            .last_resolution
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(sid)
            .copied()
        else {
            return 0;
        };
        // A DNS answer may arrive after an interface index was reused.
        // Drop only the stale family before generating first-contact routes.
        if addresses.iter().any(std::net::IpAddr::is_ipv6) {
            let routes = std::cell::OnceCell::new();
            for target in [&mut resolution.primary, &mut resolution.secondary]
                .into_iter()
                .flatten()
            {
                target.gateway_v6 = target.gateway_v6.filter(|hop| {
                    hop.link.is_none_or(|link| {
                        self.ipv6_route_link(target.interface_index)
                            == Some((hop.interface_index, link))
                            && routes
                                .get_or_init(|| self.api.get_ip_forward_table().ok())
                                .as_deref()
                                .and_then(|rows| {
                                    Self::independent_ipv6_gateway(rows, hop.interface_index)
                                })
                                == Some(hop.gateway)
                    })
                });
            }
        }
        let Some(secondary) = resolution.secondary else {
            return 0;
        };
        // Unread machine: nothing says which addresses are a LAN's or a foreign
        // tunnel's, and a `/32` planned blind would pull one into the tunnel.
        // The pass that reads it routes the rest.
        if !self
            .machine_read
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(sid)
        {
            return 0;
        }
        // The last pass's book and policy: the stores sit behind the lock every
        // settings write takes. Only before any pass are they read here.
        let inputs = match cached {
            Some(inputs) => inputs,
            None => {
                let Some(snapshot) = self.rules_provider.active_rules_for(sid) else {
                    return 0;
                };
                std::sync::Arc::new(PlanInputs {
                    generation,
                    policy: self.route_source.load_for_sid(sid),
                    rule_book: snapshot.rule_book,
                    book_source: crate::per_sid_orchestrator::BookSource::Untracked,
                    kept_direct: NetworkRouteFacts::default(),
                })
            }
        };
        let scoped = self.fqdn_cache.snapshot_for_addresses(addresses);
        let cache = snapshot_or_live(scoped.as_ref(), self.fqdn_cache.as_ref());
        let wanted: Vec<RouteEntry> = self
            .routes_from(
                &resolution,
                inputs.policy.as_ref(),
                &secondary,
                &inputs.rule_book,
                cache,
                &[],
                &inputs.first_contact_facts(sid),
            )
            .routes
            .into_iter()
            .filter(|r| {
                let host_prefix = if r.destination.is_ipv4() { 32 } else { 128 };
                r.prefix_length == host_prefix
                    && addresses.contains(&r.destination)
                    && !nrr_shared::ip_block::IpBlock::new(r.destination, host_prefix)
                        .is_some_and(|block| self.routed_for_another_user(sid, block))
            })
            .collect();
        if wanted.is_empty() {
            return 0;
        }
        match self.reconciler.install_additional(&wanted) {
            Ok(_) => {
                self.trace_first_contact_egress(sid, &wanted);
                wanted.len()
            }
            Err(e) => {
                tracing::warn!(
                    target: "nrr::route-coordinator",
                    msg_key = "route-first-contact-install-failed",
                    sid = %sid,
                    error = %e,
                    "first-contact routes did not install — the next recompute adds them",
                );
                0
            }
        }
    }

    /// Sample the OS-selected interface after submission. Linux can supply a UID;
    /// other platforms observe the service context. Neither proves packet enforcement.
    fn trace_first_contact_egress(&self, sid: &str, wanted: &[RouteEntry]) {
        if !tracing::enabled!(target: "nrr::route-coordinator", tracing::Level::DEBUG) {
            return;
        }
        let Some(secondary) = self
            .resolve_secondary_luid(sid)
            .and_then(std::num::NonZeroU64::new)
        else {
            return;
        };
        // A single OS call can outlast this budget. Do not start another
        // after it expires, and count every unobserved route explicitly.
        let started = std::time::Instant::now();
        let principal = nrr_platform_api::enforcement::UserPrincipal::from_stored(sid)
            .ok()
            .filter(|principal| {
                principal.as_unix_uid().is_some_and(|uid| {
                    *principal == nrr_platform_api::enforcement::UserPrincipal::from_linux_uid(uid)
                })
            });
        let samples = sample_first_contact_egress(
            wanted.iter().map(|route| route.destination),
            secondary,
            |destination| match principal.as_ref() {
                Some(principal) => self
                    .api
                    .observe_principal_egress(destination, principal)
                    .ok(),
                None => self.api.observe_unbound_egress(destination).ok(),
            },
            || started.elapsed() >= std::time::Duration::from_millis(100),
        );
        for (family, sample) in ["ipv4", "ipv6"].into_iter().zip(samples) {
            let EgressSample {
                on_secondary,
                elsewhere,
                unavailable,
                skipped,
            } = sample;
            if on_secondary + elsewhere + unavailable + skipped > 0 {
                tracing::debug!(
                    target: "nrr::route-coordinator",
                    family,
                    context = if principal.is_some() { "linux_uid" } else { "service" },
                    on_secondary,
                    elsewhere,
                    unavailable,
                    skipped,
                    "Observed first-contact route selection; packet enforcement is not verified",
                );
            }
        }
    }
}
