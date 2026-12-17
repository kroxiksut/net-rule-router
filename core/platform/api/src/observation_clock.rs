//! Platform source of monotonic time for diagnostics.

pub use nrr_domain::channel_diagnostics::ObservationTime;

pub trait ObservationClock: Send + Sync {
    /// Reads a monotonic clock that counts time spent suspended.
    /// Returns `None` if such a reading is unsupported or unavailable.
    fn now(&self) -> Option<ObservationTime>;
}
