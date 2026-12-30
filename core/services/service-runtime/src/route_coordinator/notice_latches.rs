//! Say it once per state change, not once per reconcile.
//!
//! Every one of these answers the same question — has this `(sid, role)`
//! already been logged in this state? — and they exist because the
//! reconcile loop runs every few seconds: without the latch a stale binding
//! floods the operational log forever. Together they are the module's
//! logging policy, which is a different subject from routing.
//!
//! Same inherent impl, split across files; `pub(super)` methods here are
//! called from other modules under this one.

use super::*;

/// How long a missing bound adapter must stay missing before it is announced
/// as removed; one value for every platform's status.
pub(super) const GONE_GRACE: std::time::Duration = crate::channel_status::GONE_GRACE;

impl SecondaryRouteCoordinator {
    /// Returns `true` the first time a given `stale → healed` binding mapping
    /// is observed for `(sid, role)` (and again whenever it changes), `false`
    /// while it repeats. Backs the once-per-state-change dedup of the
    /// stale-binding auto-heal WARN so a long-lived stale binding does not
    /// flood the operational log every reconcile cycle.
    pub(super) fn note_heal_once(
        &self,
        sid: &str,
        role: &str,
        stale_id: &str,
        healed_id: &str,
    ) -> bool {
        let key = format!("{sid}|{role}");
        let value = (stale_id.to_string(), healed_id.to_string());
        let mut guard = self.heal_logged.lock().unwrap_or_else(|p| p.into_inner());
        if guard.get(&key) == Some(&value) {
            return false;
        }
        guard.insert(key, value);
        true
    }

    /// [`Self::note_anchor_once`] for a bound adapter's new connection name.
    pub(super) fn note_rename_once(&self, sid: &str, role: &str, id: &str, name: &str) -> bool {
        self.rename_persisted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(format!("{sid}|{role}|{id}|{name}"))
    }

    /// Returns `true` the first time this `(sid, role, anchor)` is offered for
    /// persistence, `false` until the saved binding is observed. Reconcile
    /// re-derives the same anchor while the binding reload catches up.
    pub(super) fn note_anchor_once(&self, sid: &str, role: &str, anchor: &str) -> bool {
        self.anchor_persisted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(format!("{sid}|{role}|{anchor}"))
    }

    /// The persisted binding has caught up. A later assignment may need the
    /// same anchor again, so re-arm this entry after observing it in storage.
    pub(super) fn clear_anchor_persisted(&self, sid: &str, role: &str, anchor: &str) {
        self.anchor_persisted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&format!("{sid}|{role}|{anchor}"));
    }

    /// Returns `true` the first time the "bound adapter NOT FOUND" state is seen
    /// for `(sid, role)` with a given `(stale_id, live-set fingerprint)`, and
    /// again whenever either changes; `false` while it repeats. Dedups the
    /// NOT-FOUND WARN so a bound-but-absent secondary (VPN turned off) does not
    /// flood the operational log at reconcile cadence.
    pub(super) fn note_not_found_once(
        &self,
        sid: &str,
        role: &str,
        stale_id: &str,
        live_fp: &str,
    ) -> bool {
        let key = format!("{sid}|{role}");
        let value = (stale_id.to_string(), live_fp.to_string());
        let mut guard = self
            .not_found_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.get(&key) == Some(&value) {
            return false;
        }
        guard.insert(key, value);
        true
    }

    /// Returns `true` the first time the "bound adapter NOT usable" state is
    /// observed for `(sid, role)` with this `stable_id`, and again whenever
    /// the adapter transitions back to not-usable after having been usable
    /// (see [`Self::clear_not_usable`]); `false` while the same not-usable
    /// spell continues. Dedups the NOT-usable WARN so a flapping adapter does
    /// not flood the operational log at reconcile cadence.
    pub(super) fn note_not_usable_once(&self, sid: &str, role: &str, stable_id: &str) -> bool {
        let key = format!("{sid}|{role}");
        let mut guard = self
            .not_usable_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.get(&key).map(String::as_str) == Some(stable_id) {
            return false;
        }
        guard.insert(key, stable_id.to_string());
        true
    }

    /// Remember the next-hop derived for `ifindex` and say whether it is NEWS.
    ///
    /// The derive itself repeats on every resolve, so logging its result each
    /// time would bury the log in one repeated answer. The cache has to be
    /// written either way — it is what lets routing survive the catch-all
    /// routes being stripped — so the latch is the write's own return value
    /// rather than a second map.
    pub(super) fn note_derived_next_hop(&self, ifindex: u32, next_hop: std::net::Ipv4Addr) -> bool {
        self.next_hop_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(ifindex, next_hop)
            != Some(next_hop)
    }

    /// `true` the first time `sid`'s derived primary is `(ifindex, gateway)`,
    /// `false` while it stays so.
    pub(super) fn note_primary_derived_once(
        &self,
        sid: &str,
        ifindex: u32,
        gateway: std::net::Ipv4Addr,
    ) -> bool {
        let mut guard = self
            .no_next_hop_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // One entry per user: the key carries the current answer, the old one goes.
        let prefix = format!("{sid}|derived-primary|");
        let key = format!("{prefix}{ifindex}|{gateway}");
        if guard.contains(&key) {
            return false;
        }
        guard.retain(|k| !k.starts_with(&prefix));
        guard.insert(key)
    }

    /// Re-arm [`Self::note_not_usable_once`] for `(sid, role)` — called once
    /// the binding resolves to a usable adapter again, so the next
    /// usable→not-usable transition warns instead of staying silent forever.
    /// `true` once the binding `stable_id` of `(sid, role)` has been missing
    /// for [`GONE_GRACE`]. Switching an adapter off reports "no such device"
    /// for a few seconds before "disabled", and "removed" asks the user to
    /// pick another connection — the wrong advice for a switch they just
    /// flipped.
    pub(super) fn gone_long_enough(&self, sid: &str, role: &str, stable_id: &str) -> bool {
        let key = format!("{sid}|{role}");
        let mut guard = self.gone_since.lock().unwrap_or_else(|p| p.into_inner());
        let since = guard
            .entry(key)
            .and_modify(|(id, at)| {
                if id != stable_id {
                    *id = stable_id.to_string();
                    *at = std::time::Instant::now();
                }
            })
            .or_insert_with(|| (stable_id.to_string(), std::time::Instant::now()));
        since.1.elapsed() >= self.gone_grace
    }

    /// Tests that are about the announcement, not its delay.
    #[cfg(test)]
    pub(crate) fn with_gone_grace(mut self, grace: std::time::Duration) -> Self {
        self.gone_grace = grace;
        self
    }

    pub(super) fn clear_not_usable(&self, sid: &str, role: &str) {
        let key = format!("{sid}|{role}");
        self.gone_since
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
        let mut guard = self
            .not_usable_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.remove(&key);
    }

    /// `true` exactly once per no-next-hop spell for `(sid, role)` (see
    /// [`Self::no_next_hop_logged`]); `false` while the same spell continues.
    pub(super) fn note_no_next_hop_once(&self, sid: &str, role: &str) -> bool {
        let mut guard = self
            .no_next_hop_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.insert(format!("{sid}|{role}"))
    }

    /// Re-arm [`Self::note_no_next_hop_once`] for `(sid, role)` — called once
    /// the binding resolves to a route target again.
    pub(super) fn clear_no_next_hop(&self, sid: &str, role: &str) {
        let mut guard = self
            .no_next_hop_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.remove(&format!("{sid}|{role}"));
    }

    /// `true` exactly once per spell in which `sid` has no route policy;
    /// `false` while the same spell continues.
    pub(super) fn note_no_policy_once(&self, sid: &str) -> bool {
        let mut guard = self
            .no_policy_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.contains(sid) {
            return false;
        }
        guard.insert(sid.to_owned());
        true
    }

    /// Re-arm [`Self::note_no_policy_once`] for `sid` — called whenever a
    /// policy is found, so losing it again is said out loud.
    pub(super) fn clear_no_policy(&self, sid: &str) {
        self.no_policy_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
    }

    /// `true` exactly once per spell in which `sid` has a policy but no
    /// additional link bound ("choose later" in the wizard); `false` while it
    /// continues.
    pub(super) fn note_no_secondary_once(&self, sid: &str) -> bool {
        self.no_secondary_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(sid.to_owned())
    }

    /// Re-arm [`Self::note_no_secondary_once`] for `sid` — called whenever the
    /// spell ends, by a binding or by the policy going away.
    pub(super) fn clear_no_secondary(&self, sid: &str) {
        self.no_secondary_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(sid);
    }
}
