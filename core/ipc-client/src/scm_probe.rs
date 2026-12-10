//! SCM service-status probe.
//!
//! Lets the client distinguish four cases when the named pipe isn't
//! responding:
//!
//! - **NotFound** — service is not installed (no SCM entry). Pipe will
//!   never come up unless the user installs.
//! - **Stopped** — service exists but is not running. Pipe comes up when
//!   user / SCM starts the service.
//! - **StartPending / StopPending** — transitional. We back off briefly
//!   and retry without dropping into `NotInstalled`.
//! - **Running** — pipe should accept us; if connect still fails, it's
//!   a transient transport issue.
//!
//! Production calls `OpenSCManagerW(SC_MANAGER_CONNECT)` then
//! `OpenServiceW(svc, SERVICE_QUERY_STATUS)` then `QueryServiceStatusEx`.
//! All three calls are read-only and don't require admin.

#![allow(unsafe_code)]

use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows::Win32::System::Services::{
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS_PROCESS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

/// Result of a single SCM probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceProbe {
    /// Service is not installed.
    NotFound,
    /// Service exists but is stopped.
    Stopped,
    /// Service is starting up.
    StartPending,
    /// Service is shutting down.
    StopPending,
    /// Service is running.
    Running,
    /// SCM call failed for some other reason. Treat as transient.
    Unknown { code: u32 },
}

/// Service name registered in SCM. Taken from the product-identity source of
/// truth rather than mirrored by hand: this crate must not depend on the
/// service runtime, and a second literal would drift the moment the service is
/// renamed.
const SERVICE_NAME: &str = nrr_shared::product_identity::WINDOWS_SERVICE_NAME;

/// Run an SCM status query for the NetRuleRouter service. Always returns
/// some `ServiceProbe`; never panics.
pub fn probe() -> ServiceProbe {
    let status = match query_status() {
        Ok(s) => s,
        Err(QueryError::NotFound) => return ServiceProbe::NotFound,
        Err(QueryError::Code(code)) => return ServiceProbe::Unknown { code },
    };
    match status.dwCurrentState {
        SERVICE_RUNNING => ServiceProbe::Running,
        SERVICE_STOPPED => ServiceProbe::Stopped,
        SERVICE_START_PENDING => ServiceProbe::StartPending,
        SERVICE_STOP_PENDING => ServiceProbe::StopPending,
        other => ServiceProbe::Unknown { code: other.0 },
    }
}

/// The service's process id as SCM knows it: `Ok(None)` when it is not
/// installed or has no process; `Err` with the Win32 code when SCM could not
/// be asked.
pub fn service_process_id() -> Result<Option<u32>, u32> {
    process_id(query_status(), false)
}

/// A pending SCM status can contain an invalid PID.
pub(crate) fn browser_service_process_id() -> Result<Option<u32>, u32> {
    process_id(query_status(), true)
}

fn process_id(
    status: Result<SERVICE_STATUS_PROCESS, QueryError>,
    require_running: bool,
) -> Result<Option<u32>, u32> {
    match status {
        Ok(s) if require_running && s.dwCurrentState != SERVICE_RUNNING => Ok(None),
        Ok(s) => Ok(Some(s.dwProcessId).filter(|&pid| pid != 0)),
        Err(QueryError::NotFound) => Ok(None),
        Err(QueryError::Code(code)) => Err(code),
    }
}

#[cfg(test)]
mod browser_tests {
    use super::*;
    use crate::server_identity::browser_impostor_reason;

    #[test]
    fn browser_probe_must_refuse_pending_scm_pid_and_recover_when_running() {
        let pipe_pid = 42;
        let mut status = SERVICE_STATUS_PROCESS {
            dwCurrentState: SERVICE_RUNNING,
            dwProcessId: pipe_pid,
            ..Default::default()
        };
        assert!(browser_impostor_reason(pipe_pid, process_id(Ok(status), true)).is_none());
        for state in [SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_START_PENDING] {
            status.dwCurrentState = state;
            assert!(browser_impostor_reason(pipe_pid, process_id(Ok(status), true)).is_some());
        }
        status.dwCurrentState = SERVICE_RUNNING;
        assert!(browser_impostor_reason(pipe_pid, process_id(Ok(status), true)).is_none());
    }
}

enum QueryError {
    NotFound,
    Code(u32),
}

fn query_status() -> Result<SERVICE_STATUS_PROCESS, QueryError> {
    let scm = open_scm_for_query().map_err(QueryError::Code)?;
    let _scm_guard = ScHandleGuard(scm);
    let svc = match open_service_for_query(scm) {
        OpenSvcResult::Ok(h) => h,
        OpenSvcResult::NotFound => return Err(QueryError::NotFound),
        OpenSvcResult::OtherError(code) => return Err(QueryError::Code(code)),
    };
    let _svc_guard = ScHandleGuard(svc);

    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut bytes_needed = 0u32;
    // SAFETY: `status` is a POD struct on stack; size is the buffer
    // capacity; bytes_needed is a stack out-pointer. svc is a valid
    // handle owned by the guard.
    unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(std::slice::from_raw_parts_mut(
                &mut status as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )),
            &mut bytes_needed as *mut u32,
        )
    }
    .map_err(|e| QueryError::Code(win32_code(&e)))?;
    Ok(status)
}

/// The Win32 code behind a windows-rs error.
///
/// `Error::code()` is an HRESULT, and windows-rs wraps Win32 failures with
/// `HRESULT::from_win32` — `ERROR_SERVICE_DOES_NOT_EXIST` (1060) arrives as
/// `0x80070424`. Comparing the raw HRESULT with the Win32 number reads
/// correctly and never matches, which is how "service not installed" stayed
/// unreachable. Unwrap the FACILITY_WIN32 form here, once, for every caller.
fn win32_code(err: &windows::core::Error) -> u32 {
    let hr = err.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        hr & 0xFFFF
    } else {
        hr
    }
}

/// Open SCM for read-only queries. No admin needed.
fn open_scm_for_query() -> Result<SC_HANDLE, u32> {
    // SAFETY: passing nulls for machine name and database name targets
    // local SCM with the default database; access flag is read-only.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| win32_code(&e))
}

enum OpenSvcResult {
    Ok(SC_HANDLE),
    NotFound,
    OtherError(u32),
}

fn open_service_for_query(scm: SC_HANDLE) -> OpenSvcResult {
    let wide: Vec<u16> = SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: scm is a valid SCM handle; wide is null-terminated; access
    // flag SERVICE_QUERY_STATUS is read-only and doesn't require admin.
    let result = unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) };
    match result {
        Ok(h) => OpenSvcResult::Ok(h),
        Err(e) => {
            let code = win32_code(&e);
            if code == ERROR_SERVICE_DOES_NOT_EXIST.0 {
                OpenSvcResult::NotFound
            } else {
                OpenSvcResult::OtherError(code)
            }
        }
    }
}

/// RAII closer for SC_HANDLE.
struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: handle came from OpenSCManagerW or OpenServiceW;
            // matching close is CloseServiceHandle.
            unsafe {
                let _ = windows::Win32::System::Services::CloseServiceHandle(self.0);
            }
            self.0 = SC_HANDLE::default();
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_win32_failure_wrapped_in_an_hresult_reads_back_as_its_win32_code() {
        // What windows-rs actually hands us for a missing service.
        let wrapped =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0424_u32 as i32));
        assert_eq!(win32_code(&wrapped), ERROR_SERVICE_DOES_NOT_EXIST.0);
    }

    #[test]
    fn an_hresult_that_is_not_a_wrapped_win32_code_passes_through() {
        // E_NOINTERFACE — facility ITF, nothing to unwrap.
        let other =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8000_4002_u32 as i32));
        assert_eq!(win32_code(&other), 0x8000_4002);
    }

    #[test]
    fn service_probe_variants_distinct_in_match() {
        // Sanity that match exhaustiveness for every variant compiles.
        let variants = [
            ServiceProbe::NotFound,
            ServiceProbe::Stopped,
            ServiceProbe::StartPending,
            ServiceProbe::StopPending,
            ServiceProbe::Running,
            ServiceProbe::Unknown { code: 0 },
        ];
        for v in variants {
            let _: &str = match v {
                ServiceProbe::NotFound => "not-found",
                ServiceProbe::Stopped => "stopped",
                ServiceProbe::StartPending => "start-pending",
                ServiceProbe::StopPending => "stop-pending",
                ServiceProbe::Running => "running",
                ServiceProbe::Unknown { .. } => "unknown",
            };
        }
    }
}
