//! `CLOCK_BOOTTIME`: monotonic like `Instant`, but it keeps counting while the
//! machine is suspended, which `CLOCK_MONOTONIC` does not.

#![allow(unsafe_code)]

use std::time::Duration;

use nrr_platform_api::observation_clock::{ObservationClock, ObservationTime};

/// Diagnostic readings require `CLOCK_BOOTTIME`.
pub struct LinuxObservationClock;

impl ObservationClock for LinuxObservationClock {
    fn now(&self) -> Option<ObservationTime> {
        #[cfg(target_os = "linux")]
        {
            observation_time(read)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn observation_time(
    read: impl FnOnce(libc::clockid_t) -> Option<Duration>,
) -> Option<ObservationTime> {
    read(libc::CLOCK_BOOTTIME).map(ObservationTime::from_elapsed)
}

/// Time since boot, sleep included. A kernel that refuses the clock (it has
/// existed since 2.6.39) falls back to the monotonic one.
#[must_use]
pub fn since_boot() -> Duration {
    #[cfg(target_os = "linux")]
    {
        read(libc::CLOCK_BOOTTIME)
            .or_else(|| read(libc::CLOCK_MONOTONIC))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Duration::ZERO
    }
}

#[cfg(target_os = "linux")]
fn read(clock: libc::clockid_t) -> Option<Duration> {
    let mut at = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `at` is live and writable for the call, which fills it and
    // keeps no pointer.
    let rc = unsafe { libc::clock_gettime(clock, &mut at) };
    if rc != 0 {
        return None;
    }
    Some(Duration::new(
        u64::try_from(at.tv_sec).ok()?,
        u32::try_from(at.tv_nsec).ok()?,
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn observation_clock_rejects_an_unavailable_boottime_read() {
        assert_eq!(
            observation_time(|clock| (clock != libc::CLOCK_BOOTTIME).then_some(Duration::ZERO)),
            None
        );
    }

    #[test]
    fn observation_clock_uses_boottime_on_the_running_kernel() -> Result<(), &'static str> {
        let before = read(libc::CLOCK_BOOTTIME).ok_or("CLOCK_BOOTTIME unavailable")?;
        let observed = LinuxObservationClock
            .now()
            .ok_or("observation clock unavailable")?;
        let after = read(libc::CLOCK_BOOTTIME).ok_or("CLOCK_BOOTTIME unavailable")?;
        assert!(
            (ObservationTime::from_elapsed(before)..=ObservationTime::from_elapsed(after))
                .contains(&observed)
        );
        Ok(())
    }

    #[test]
    fn the_boot_clock_runs_forward_and_is_at_least_the_monotonic_one() {
        let first = since_boot();
        let second = since_boot();
        assert!(second >= first);
        // BOOTTIME = MONOTONIC + time spent suspended.
        assert!(
            first + Duration::from_millis(50) >= read(libc::CLOCK_MONOTONIC).unwrap_or_default()
        );
    }
}
