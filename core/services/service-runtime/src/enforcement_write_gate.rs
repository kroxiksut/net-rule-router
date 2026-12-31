//! Coordinates ordinary enforcement passes with a machine-wide managed batch.

use std::fmt;
use std::sync::{Condvar, Mutex};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct EnforcementWriteGate {
    state: Mutex<State>,
    finished: Condvar,
}

#[derive(Default)]
struct State {
    ordinary: usize,
    managed: Option<ThreadId>,
    recovery_required: bool,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteAdmissionError {
    Busy,
    RecoveryRequired,
}

impl fmt::Display for WriteAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("another enforcement operation is in progress"),
            Self::RecoveryRequired => f.write_str("managed enforcement requires reconciliation"),
        }
    }
}

impl From<WriteAdmissionError> for nrr_platform_api::PlatformError {
    fn from(error: WriteAdmissionError) -> Self {
        Self::Transient {
            operation: "admit enforcement write",
            detail: error.to_string(),
        }
    }
}

impl EnforcementWriteGate {
    pub(crate) fn ordinary(&self) -> Result<OrdinaryWrite<'_>, WriteAdmissionError> {
        self.admit_ordinary(None)
    }

    pub(crate) fn ordinary_within(
        &self,
        wait: Duration,
    ) -> Result<OrdinaryWrite<'_>, WriteAdmissionError> {
        self.admit_ordinary(Some(wait))
    }

    fn admit_ordinary(
        &self,
        wait: Option<Duration>,
    ) -> Result<OrdinaryWrite<'_>, WriteAdmissionError> {
        use WriteAdmissionError::{Busy, RecoveryRequired};

        let started = Instant::now();
        let current = thread::current().id();
        let mut state = self.state.lock().map_err(|_| RecoveryRequired)?;
        while let Some(managed) = state.managed {
            // A native managed batch cannot enter an ordinary writer recursively.
            if managed == current {
                return Err(Busy);
            }
            state = match wait {
                Some(limit) => {
                    let left = limit.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        return Err(Busy);
                    }
                    self.finished
                        .wait_timeout(state, left)
                        .map_err(|_| RecoveryRequired)?
                        .0
                }
                None => self.finished.wait(state).map_err(|_| RecoveryRequired)?,
            };
        }
        if state.recovery_required {
            return Err(RecoveryRequired);
        }
        state.ordinary = state.ordinary.checked_add(1).ok_or(RecoveryRequired)?;
        Ok(OrdinaryWrite { gate: self })
    }

    // Managed admission never queues. An ordinary WFP pass can enter its
    // route hook even while an administrator is attempting a managed change.
    pub(crate) fn try_managed(&self) -> Result<ManagedWrite<'_>, WriteAdmissionError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| WriteAdmissionError::RecoveryRequired)?;
        if state.managed.is_some() || state.ordinary != 0 {
            return Err(WriteAdmissionError::Busy);
        }
        state.managed = Some(thread::current().id());
        Ok(ManagedWrite {
            gate: self,
            was_held: state.recovery_required,
            stable: false,
            changed: false,
        })
    }

    pub(crate) fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .generation
    }
}

pub(crate) struct OrdinaryWrite<'a> {
    gate: &'a EnforcementWriteGate,
}

impl Drop for OrdinaryWrite<'_> {
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.ordinary -= 1;
    }
}

pub(crate) struct ManagedWrite<'a> {
    gate: &'a EnforcementWriteGate,
    was_held: bool,
    stable: bool,
    changed: bool,
}

impl ManagedWrite<'_> {
    pub(crate) fn was_held(&self) -> bool {
        self.was_held
    }

    pub(crate) fn complete(mut self, stable: bool, changed: bool) {
        self.stable = stable;
        self.changed = changed;
    }
}

impl Drop for ManagedWrite<'_> {
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.recovery_required = !self.stable;
        if self.changed {
            state.generation = state.generation.wrapping_add(1);
        }
        state.managed = None;
        self.gate.finished.notify_all();
    }
}
