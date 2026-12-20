//! Bounded transition reporting for DNS source resolution.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reason {
    NoPolicy,
    NoBinding,
    AdapterEnumeration,
    NoMatch,
    AmbiguousMatch,
    TargetUnavailable,
    LivenessRejected,
    IndexMismatch,
    AdapterDown,
    NoIpv4,
    InvalidIndex,
}

const MAX_SIDS: usize = 64;
const MAX_SID_BYTES: usize = 184;
const MAX_EVENTS_PER_SECOND: u8 = 8;

#[derive(Default)]
pub(super) struct Diagnostics(std::sync::Mutex<State>);

#[derive(Default)]
struct State {
    failures: std::collections::HashMap<String, Reason>,
    window: Option<std::time::Instant>,
    emitted: u8,
}

impl Diagnostics {
    pub(super) fn observe(&self, sid: &str, reason: Option<Reason>) -> bool {
        self.observe_at(sid, reason, std::time::Instant::now())
    }

    fn observe_at(&self, sid: &str, reason: Option<Reason>, now: std::time::Instant) -> bool {
        if sid.len() > MAX_SID_BYTES {
            return false;
        }
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        // Remember only emitted transitions. A rate-limited change must remain
        // eligible for reporting on the next observation after the window.
        let changed = state.failures.get(sid).copied() != reason;
        if !changed {
            return false;
        }
        if state
            .window
            .is_none_or(|start| now.duration_since(start) >= std::time::Duration::from_secs(1))
        {
            state.window = Some(now);
            state.emitted = 0;
        }
        if state.emitted >= MAX_EVENTS_PER_SECOND {
            return false;
        }
        match reason {
            Some(reason) => {
                if !state.failures.contains_key(sid) && state.failures.len() >= MAX_SIDS {
                    state.failures.clear();
                }
                state.failures.insert(sid.to_owned(), reason);
            }
            None => {
                state.failures.remove(sid);
            }
        }
        state.emitted += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_failure_changes_and_recovery_without_repeating() {
        let diagnostics = Diagnostics::default();
        assert!(diagnostics.observe("user-a", Some(Reason::NoMatch)));
        assert!(!diagnostics.observe("user-a", Some(Reason::NoMatch)));
        assert!(diagnostics.observe("user-a", Some(Reason::TargetUnavailable)));
        assert!(diagnostics.observe("user-a", None));
        assert!(!diagnostics.observe("user-a", None));
        assert!(diagnostics.observe("user-a", Some(Reason::NoMatch)));
    }

    #[test]
    fn distinct_users_cannot_grow_the_diagnostic_cache_without_bound() {
        let diagnostics = Diagnostics::default();
        let now = std::time::Instant::now();
        for index in 0..MAX_SIDS * 3 {
            diagnostics.observe_at(
                &format!("user-{index}"),
                Some(Reason::NoMatch),
                now + std::time::Duration::from_secs(index as u64),
            );
        }
        let state = diagnostics.0.lock().unwrap_or_else(|p| p.into_inner());
        assert!(state.failures.len() <= MAX_SIDS);
        assert!(state.emitted <= MAX_EVENTS_PER_SECOND);
    }

    #[test]
    fn suppressed_failure_is_reported_on_next_observation_after_window() {
        let diagnostics = Diagnostics::default();
        let now = std::time::Instant::now();
        for index in 0..MAX_EVENTS_PER_SECOND {
            assert!(diagnostics.observe_at(&format!("user-{index}"), Some(Reason::NoMatch), now));
        }
        assert!(!diagnostics.observe_at("later", Some(Reason::TargetUnavailable), now));
        assert!(diagnostics.observe_at(
            "later",
            Some(Reason::TargetUnavailable),
            now + std::time::Duration::from_secs(2),
        ));
    }
}
