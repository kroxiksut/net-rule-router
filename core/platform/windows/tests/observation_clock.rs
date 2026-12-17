#[cfg(windows)]
use std::time::Duration;

use nrr_platform_api::observation_clock::ObservationClock;
#[cfg(windows)]
use nrr_platform_api::observation_clock::ObservationTime;
use nrr_platform_windows::windows_api::WindowsObservationClock;
#[cfg(windows)]
use windows::Win32::System::SystemInformation::GetTickCount64;

#[cfg(windows)]
#[test]
#[allow(unsafe_code)]
fn observation_clock_uses_the_system_uptime_counter() -> Result<(), &'static str> {
    // SAFETY: this API takes no arguments and returns a counter by value.
    let before = ObservationTime::from_elapsed(Duration::from_millis(unsafe { GetTickCount64() }));
    let observed = WindowsObservationClock
        .now()
        .ok_or("observation clock unavailable")?;
    // SAFETY: this API takes no arguments and returns a counter by value.
    let after = ObservationTime::from_elapsed(Duration::from_millis(unsafe { GetTickCount64() }));
    assert!((before..=after).contains(&observed));
    Ok(())
}

#[cfg(not(windows))]
#[test]
fn observation_clock_has_no_substitute_outside_windows() {
    assert_eq!(WindowsObservationClock.now(), None);
}
