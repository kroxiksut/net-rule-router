//! Caller identity check for the named pipe.
//!
//! For each accepted pipe connection we determine:
//!
//! 1. the client's process id (`GetNamedPipeClientProcessId`)
//! 2. the client's exe path (`QueryFullProcessImageNameW`, any length)
//! 3. whether the process token is at low integrity (rejected)
//!
//! The exe path's basename is compared (case-insensitive) against a small
//! whitelist:
//!
//! | exe basename | profile |
//! |--------------|---------|
//! | `NetRuleRouter.exe` | `IpcClientProfile::GuiInteractive` |
//! | `NetRuleRouterTray.exe` | `IpcClientProfile::TrayLightweight` |
//! | `nrr-cli.exe` | `IpcClientProfile::AdminConsole` (read/diagnose only) |
//! | `nrr-tui.exe` | `IpcClientProfile::Tui` |
//! | anything else | rejected (`UnknownProcess`) |
//!
//! `nrr-service.exe` is also rejected — the service must not talk to
//! itself over the pipe.
//!
//! Token elevation (`caller_is_elevated`) is read from
//! `GetTokenInformation(TokenElevation)` and forwarded to the IPC router
//! so privileged operations correctly enforce admin requirement.

#![cfg(target_os = "windows")]
#![allow(unsafe_code)]

use std::path::Path;

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, LocalFree, BOOL, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetTokenInformation, RevertToSelf, TokenElevation, TokenIntegrityLevel, TokenSessionId,
    TokenStatistics, TokenUser, PSID, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TOKEN_STATISTICS, TOKEN_USER,
};
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use nrr_shared::ipc::IpcClientProfile;
use nrr_shared::product_identity::BinaryRole;

/// Result of an identity check on an accepted pipe connection.
pub struct ClientIdentity {
    pub profile: IpcClientProfile,
    pub caller_is_elevated: bool,
    pub process_id: u32,
    /// String form of the caller's user SID (`S-1-5-21-...`), used to key
    /// per-SID storage and policy application. Extracted via
    /// `GetTokenInformation(TokenUser) + ConvertSidToStringSidW`.
    pub caller_sid: String,
    /// Captured while the connecting process token is still open. DNS
    /// observation requests additionally require a matching message token.
    pub message_identity: Option<MessageIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageIdentity {
    sid: String,
    logon_id: (u32, i32),
    session_id: u32,
    elevated: bool,
}

fn same_message_identity(expected: &MessageIdentity, actual: &MessageIdentity) -> bool {
    expected.sid.eq_ignore_ascii_case(&actual.sid)
        && expected.logon_id == actual.logon_id
        && expected.session_id == actual.session_id
        && expected.elevated == actual.elevated
}

/// Read only the token attributes needed to bind a request to its connection.
fn message_identity(token: HANDLE) -> Result<MessageIdentity, ClientRejectReason> {
    let mut statistics = TOKEN_STATISTICS::default();
    let mut session_id = 0u32;
    let mut returned = 0u32;
    // SAFETY: both output buffers have the exact size required by their
    // respective information classes and live throughout the calls.
    unsafe {
        GetTokenInformation(
            token,
            TokenStatistics,
            Some(&mut statistics as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_STATISTICS>() as u32,
            &mut returned,
        )
        .map_err(|e| ClientRejectReason::TokenQueryFailed {
            code: e.code().0 as u32,
        })?;
        GetTokenInformation(
            token,
            TokenSessionId,
            Some(&mut session_id as *mut _ as *mut _),
            std::mem::size_of::<u32>() as u32,
            &mut returned,
        )
        .map_err(|e| ClientRejectReason::TokenQueryFailed {
            code: e.code().0 as u32,
        })?;
    }
    if is_low_integrity(token)? {
        return Err(ClientRejectReason::LowIntegrityLevel);
    }
    Ok(MessageIdentity {
        sid: query_user_sid(token)?,
        logon_id: (
            statistics.AuthenticationId.LowPart,
            statistics.AuthenticationId.HighPart,
        ),
        session_id,
        elevated: is_elevated(token)?,
    })
}

/// Revert before doing any further work. Windows requires terminating the
/// process if reverting fails, since its thread may still be impersonating.
struct RevertOnDrop;

impl Drop for RevertOnDrop {
    fn drop(&mut self) {
        // SAFETY: this guard is created on the reader thread immediately after
        // that thread successfully impersonates the last pipe message.
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    }
}

/// Call on the sole reader thread immediately after reading a complete frame,
/// before reading another frame. No handler executes while impersonating.
pub fn verify_pipe_message(pipe: HANDLE, expected: Option<&MessageIdentity>) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    // SAFETY: pipe is the connected server handle, and this thread has just
    // completed the read of the message being checked.
    if unsafe { ImpersonateNamedPipeClient(pipe) }.is_err() {
        return false;
    }
    let revert = RevertOnDrop;
    let mut token = HANDLE::default();
    // SAFETY: the current thread is impersonating and token is a valid output
    // pointer. OpenAsSelf checks access using the service's own context.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, BOOL(1), &mut token) };
    drop(revert);
    if opened.is_err() {
        return false;
    }
    let token = HandleGuard(token);
    message_identity(token.0).is_ok_and(|actual| same_message_identity(expected, &actual))
}

#[cfg(test)]
pub(crate) fn current_process_message_identity() -> Result<MessageIdentity, ClientRejectReason> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for this process.
    let process = unsafe { windows::Win32::System::Threading::GetCurrentProcess() };
    let token = HandleGuard(open_process_token(process)?);
    message_identity(token.0)
}

/// Why a connection was rejected during identity check.
#[derive(Debug, Clone)]
pub enum ClientRejectReason {
    /// `GetNamedPipeClientProcessId` failed.
    ClientProcessIdFailed { code: u32 },
    /// `OpenProcess` failed (process exited, no rights, etc).
    OpenProcessFailed { code: u32 },
    /// `QueryFullProcessImageNameW` failed.
    QueryImageNameFailed { code: u32 },
    /// Exe basename is not on the whitelist.
    UnknownProcess { exe_basename: String },
    /// Process integrity level is Low (or below) — rejected.
    LowIntegrityLevel,
    /// Token query failed when checking integrity / elevation.
    TokenQueryFailed { code: u32 },
}

impl std::fmt::Display for ClientRejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClientProcessIdFailed { code } => {
                write!(f, "GetNamedPipeClientProcessId failed (0x{code:08X})")
            }
            Self::OpenProcessFailed { code } => {
                write!(f, "OpenProcess failed (0x{code:08X})")
            }
            Self::QueryImageNameFailed { code } => {
                write!(f, "QueryFullProcessImageNameW failed (0x{code:08X})")
            }
            Self::UnknownProcess { exe_basename } => {
                write!(f, "unknown client exe basename: {exe_basename}")
            }
            Self::LowIntegrityLevel => write!(f, "client process is at low integrity level"),
            Self::TokenQueryFailed { code } => {
                write!(f, "token query failed (0x{code:08X})")
            }
        }
    }
}

/// Whitelist mapping from exe basename to client profile.
/// Case-insensitive. `nrr-service.exe` and any other name are rejected
/// (returns `None`).
///
/// Names come from [`BinaryRole`], never from literals here: this is a
/// security control keyed on file names the product identity owns, and a
/// rename there would otherwise compile green while locking the GUI, tray and
/// console out of the service with no test failing.
fn classify_exe_basename(basename: &str) -> Option<IpcClientProfile> {
    let lower = basename.to_ascii_lowercase();
    let matches = |role: BinaryRole| lower == role.windows_file_name().to_ascii_lowercase();
    if matches(BinaryRole::Gui) {
        Some(IpcClientProfile::GuiInteractive)
    } else if matches(BinaryRole::Tray) {
        Some(IpcClientProfile::TrayLightweight)
    } else if matches(BinaryRole::Console) {
        // The administrative console. Admitted so it can collect diagnostics
        // through the same code path the application uses; the profile is what
        // keeps it to reading — it cannot invoke a policy change even by bug.
        Some(IpcClientProfile::AdminConsole)
    } else if matches(BinaryRole::Tui) {
        Some(IpcClientProfile::Tui)
    } else if matches(BinaryRole::Ctl) {
        Some(IpcClientProfile::CtlAutomation)
    } else if lower == nrr_shared::product_identity::BROWSER_NATIVE_HOST_WINDOWS_FILE_NAME {
        // The name is not browser/extension authentication: a same-user
        // process can copy it. The profile permits negotiation and a narrow
        // read-only browser policy query for the OS user.
        Some(IpcClientProfile::BrowserNative)
    } else {
        // Includes `BinaryRole::Service` — explicitly rejected.
        None
    }
}

/// Public entrypoint: classify a connected pipe handle.
///
/// On success, returns `ClientIdentity`. On failure (Win32 error or
/// unknown process), returns `ClientRejectReason` so the server can
/// decide whether to log/audit and close the handle.
pub fn classify_pipe_client(pipe: HANDLE) -> Result<ClientIdentity, ClientRejectReason> {
    let pid = client_process_id(pipe)?;

    // Open the process for read-only inspection.
    // SAFETY: PROCESS_QUERY_LIMITED_INFORMATION is the minimum right we
    // need; we close the handle in an RAII guard.
    let process = unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, BOOL(0), pid).map_err(|e| {
            ClientRejectReason::OpenProcessFailed {
                code: e.code().0 as u32,
            }
        })?
    };
    let process_guard = HandleGuard(process);

    let exe_path = nrr_platform_windows::win32_ffi::process::image_path_of(process_guard.0)
        .map_err(|e| ClientRejectReason::QueryImageNameFailed {
            code: e.code().0 as u32,
        })?;
    let basename = exe_basename(&exe_path);

    let profile =
        classify_exe_basename(&basename).ok_or_else(|| ClientRejectReason::UnknownProcess {
            exe_basename: basename.clone(),
        })?;

    // Token integrity + elevation.
    let token = open_process_token(process_guard.0)?;
    let token_guard = HandleGuard(token);

    if is_low_integrity(token_guard.0)? {
        return Err(ClientRejectReason::LowIntegrityLevel);
    }
    let elevated = is_elevated(token_guard.0)?;
    let caller_sid = query_user_sid(token_guard.0)?;

    Ok(ClientIdentity {
        profile,
        caller_is_elevated: elevated,
        process_id: pid,
        caller_sid,
        message_identity: message_identity(token_guard.0).ok(),
    })
}

/// Whether `pid` runs in session 0, where services and boot-time tasks live.
/// A tray there is no person at a screen, so it must not make its account a
/// routing user (a task under an account that never signs in would otherwise
/// become the longest-served one).
pub fn in_service_session(pid: u32) -> bool {
    let mut session = 0u32;
    // SAFETY: `session` is a valid out-param for the call's duration.
    let found = unsafe {
        windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(pid, &mut session).is_ok()
    };
    is_service_session(found.then_some(session))
}

/// Session 0 only when the lookup succeeded: a process whose session cannot be
/// read is not assumed to be a service.
fn is_service_session(session: Option<u32>) -> bool {
    session == Some(0)
}

fn client_process_id(pipe: HANDLE) -> Result<u32, ClientRejectReason> {
    let mut pid: u32 = 0;
    // SAFETY: pipe is a valid named-pipe handle owned by the caller; pid
    // out-pointer is on the stack.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut pid as *mut u32) };
    if ok.is_err() {
        return Err(ClientRejectReason::ClientProcessIdFailed {
            code: unsafe { windows::Win32::Foundation::GetLastError().0 },
        });
    }
    Ok(pid)
}

/// The file name the whitelist is keyed on; empty when the path has none.
fn exe_basename(image_path: &str) -> String {
    Path::new(image_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string()
}

fn open_process_token(process: HANDLE) -> Result<HANDLE, ClientRejectReason> {
    let mut token = HANDLE::default();
    // SAFETY: process is valid for the duration of this call; token out
    // pointer is on the stack.
    unsafe {
        OpenProcessToken(process, TOKEN_QUERY, &mut token as *mut HANDLE).map_err(|e| {
            ClientRejectReason::TokenQueryFailed {
                code: e.code().0 as u32,
            }
        })?;
    }
    Ok(token)
}

fn is_elevated(token: HANDLE) -> Result<bool, ClientRejectReason> {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: TOKEN_ELEVATION is a POD struct; we pass its size and a
    // valid pointer.
    unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned as *mut u32,
        )
        .map_err(|e| ClientRejectReason::TokenQueryFailed {
            code: e.code().0 as u32,
        })?;
    }
    Ok(elevation.TokenIsElevated != 0)
}

fn is_low_integrity(token: HANDLE) -> Result<bool, ClientRejectReason> {
    // First call to determine required size.
    let mut needed = 0u32;
    // SAFETY: nullable buffer, returned size goes to `needed`.
    let _ = unsafe {
        GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed as *mut u32)
    };
    if needed == 0 {
        return Err(ClientRejectReason::TokenQueryFailed {
            code: unsafe { windows::Win32::Foundation::GetLastError().0 },
        });
    }

    // SAFETY: pointer cast to TOKEN_MANDATORY_LABEL is well-defined because
    // the buffer is suitably aligned. Vec<u8>::as_mut_ptr is aligned to 1; the
    // struct requires alignment 8 — Win32 tolerates this for variable-sized
    // structs and returns the SID inline, but we allocate via Box<[u64]> for
    // 8-byte alignment to be safe.
    let mut aligned: Box<[u64]> = vec![0u64; (needed as usize).div_ceil(8)].into_boxed_slice();
    let aligned_ptr = aligned.as_mut_ptr() as *mut u8;
    // SAFETY: aligned_ptr points at `aligned.len() * 8` bytes which is at
    // least `needed`.
    unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(aligned_ptr as *mut _),
            needed,
            &mut needed as *mut u32,
        )
        .map_err(|e| ClientRejectReason::TokenQueryFailed {
            code: e.code().0 as u32,
        })?;
    }

    // Pull out the integrity level: the last sub-authority of the SID.
    // SAFETY: aligned holds a valid TOKEN_MANDATORY_LABEL followed by SID
    // sub-authorities. We use the windows crate helpers to read the SID
    // sub-authority count and the last sub-authority.
    let label = unsafe { &*(aligned_ptr as *const TOKEN_MANDATORY_LABEL) };
    let sid = label.Label.Sid;
    if sid.0.is_null() {
        return Err(ClientRejectReason::TokenQueryFailed { code: 0 });
    }
    // SAFETY: sid is non-null and points at a valid SID structure
    // returned by Win32.
    let rid = unsafe { extract_integrity_rid(sid) };

    // Per WinNT.h:
    //   SECURITY_MANDATORY_UNTRUSTED_RID = 0x0
    //   SECURITY_MANDATORY_LOW_RID       = 0x1000
    //   SECURITY_MANDATORY_MEDIUM_RID    = 0x2000
    //   SECURITY_MANDATORY_HIGH_RID      = 0x3000
    //   SECURITY_MANDATORY_SYSTEM_RID    = 0x4000
    Ok(rid <= 0x1000)
}

/// SAFETY: caller must pass a non-null PSID returned by Win32 that has a
/// valid sub-authority array.
unsafe fn extract_integrity_rid(sid: PSID) -> u32 {
    use windows::Win32::Security::{GetSidSubAuthority, GetSidSubAuthorityCount};
    let count_ptr = GetSidSubAuthorityCount(sid);
    if count_ptr.is_null() {
        return 0;
    }
    let count = *count_ptr;
    if count == 0 {
        return 0;
    }
    let last_index = (count - 1) as u32;
    let rid_ptr = GetSidSubAuthority(sid, last_index);
    if rid_ptr.is_null() {
        return 0;
    }
    *rid_ptr
}

/// Extract the caller's user SID as a string, used to key per-SID storage
/// and policy application.
///
/// Two-call pattern: first `GetTokenInformation(TokenUser, NULL, 0, &needed)`
/// to discover buffer size, then a second call to populate. The
/// `TOKEN_USER` struct's `User.Sid` is a `PSID` pointing into the same
/// buffer; we hand it to `ConvertSidToStringSidW` which allocates the
/// string with `LocalAlloc`, requiring `LocalFree` afterwards.
fn query_user_sid(token: HANDLE) -> Result<String, ClientRejectReason> {
    let mut needed = 0u32;
    // SAFETY: NULL buffer returns required size in `needed` and an error
    // (ERROR_INSUFFICIENT_BUFFER), which we ignore — only `needed` matters.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed as *mut u32) };
    if needed == 0 {
        return Err(ClientRejectReason::TokenQueryFailed {
            code: unsafe { windows::Win32::Foundation::GetLastError().0 },
        });
    }

    // 8-byte aligned buffer to hold TOKEN_USER + embedded SID bytes.
    let mut aligned: Box<[u64]> = vec![0u64; needed as usize / 8 + 1].into_boxed_slice();
    let buf_ptr = aligned.as_mut_ptr() as *mut u8;
    // SAFETY: buf_ptr points at `aligned.len() * 8 >= needed` bytes.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf_ptr as *mut _),
            needed,
            &mut needed as *mut u32,
        )
        .map_err(|e| ClientRejectReason::TokenQueryFailed {
            code: e.code().0 as u32,
        })?;
    }

    // SAFETY: TOKEN_USER is at offset 0 of the buffer. `User.Sid` is a
    // PSID pointing into the same buffer at the inline SID bytes.
    let token_user = unsafe { &*(buf_ptr as *const TOKEN_USER) };
    let psid: PSID = token_user.User.Sid;
    if psid.0.is_null() {
        return Err(ClientRejectReason::TokenQueryFailed { code: 0 });
    }

    let mut wide_ptr: PWSTR = PWSTR::null();
    // SAFETY: psid is a non-null PSID we just received from Win32; out
    // pointer receives a LocalAlloc'd UTF-16 string we must free.
    unsafe {
        ConvertSidToStringSidW(psid, &mut wide_ptr as *mut PWSTR).map_err(|e| {
            ClientRejectReason::TokenQueryFailed {
                code: e.code().0 as u32,
            }
        })?;
    }
    if wide_ptr.0.is_null() {
        return Err(ClientRejectReason::TokenQueryFailed { code: 0 });
    }

    // SAFETY: wide_ptr points at a null-terminated UTF-16 string allocated
    // by Win32 via LocalAlloc.
    let s = unsafe { read_pwstr_to_string(wide_ptr) };
    // SAFETY: wide_ptr was returned by ConvertSidToStringSidW which
    // documents LocalFree as the matching deallocation.
    unsafe {
        let _ = LocalFree(HLOCAL(wide_ptr.0 as _));
    }
    Ok(s)
}

/// SAFETY: `p` must be either null or a pointer to a null-terminated
/// UTF-16 string.
unsafe fn read_pwstr_to_string(p: PWSTR) -> String {
    if p.0.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.0.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(p.0, len);
    String::from_utf16_lossy(slice)
}

/// RAII wrapper that calls `CloseHandle` on drop.
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: handle is one of: process handle from OpenProcess,
            // or token handle from OpenProcessToken. Both are closed via
            // CloseHandle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_logon_of_the_same_user_cannot_use_the_connection_identity() {
        let expected = MessageIdentity {
            sid: "S-1-5-21-1".into(),
            logon_id: (10, 0),
            session_id: 2,
            elevated: false,
        };
        let other_logon = MessageIdentity {
            logon_id: (11, 0),
            ..expected.clone()
        };
        assert!(!same_message_identity(&expected, &other_logon));
        assert!(same_message_identity(&expected, &expected));
    }

    #[test]
    fn a_different_session_or_elevation_cannot_use_the_connection_identity() {
        let expected = MessageIdentity {
            sid: "S-1-5-21-1".into(),
            logon_id: (10, 0),
            session_id: 2,
            elevated: false,
        };
        assert!(!same_message_identity(
            &expected,
            &MessageIdentity {
                session_id: 3,
                ..expected.clone()
            }
        ));
        assert!(!same_message_identity(
            &expected,
            &MessageIdentity {
                elevated: true,
                ..expected.clone()
            }
        ));
    }

    #[test]
    fn only_a_confirmed_session_zero_counts_as_the_service_session() {
        assert!(is_service_session(Some(0)));
        assert!(!is_service_session(Some(1)));
        assert!(!is_service_session(Some(3)));
        assert!(!is_service_session(None));
    }

    #[test]
    fn whitelist_accepts_gui_exe() {
        assert_eq!(
            classify_exe_basename("NetRuleRouter.exe"),
            Some(IpcClientProfile::GuiInteractive)
        );
        assert_eq!(
            classify_exe_basename("netrulerouter.exe"),
            Some(IpcClientProfile::GuiInteractive)
        );
    }

    #[test]
    fn whitelist_accepts_tray_exe() {
        assert_eq!(
            classify_exe_basename("NetRuleRouterTray.exe"),
            Some(IpcClientProfile::TrayLightweight)
        );
    }

    /// A client installed under a path past the old fixed buffer is still
    /// classified by its file name.
    #[test]
    fn a_long_install_path_keeps_its_basename() {
        let deep = format!(r"C:\{}\NetRuleRouter.exe", "d".repeat(1_500));
        assert_eq!(exe_basename(&deep), "NetRuleRouter.exe");
        assert_eq!(
            classify_exe_basename(&exe_basename(&deep)),
            Some(IpcClientProfile::GuiInteractive)
        );
    }

    /// The same read the pipe check runs, on this test process.
    #[test]
    fn the_image_of_an_open_process_names_its_executable() {
        // SAFETY: the pseudo-handle of this process needs no closing.
        let own = unsafe { windows::Win32::System::Threading::GetCurrentProcess() };
        let path = nrr_platform_windows::win32_ffi::process::image_path_of(own).expect("image");
        let exe = std::env::current_exe().expect("exe");
        assert_eq!(
            exe_basename(&path).to_ascii_lowercase(),
            exe.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
        );
    }

    #[test]
    fn whitelist_accepts_tui_exe() {
        assert_eq!(
            classify_exe_basename("nrr-tui.exe"),
            Some(IpcClientProfile::Tui)
        );
        assert_eq!(
            classify_exe_basename("NRR-TUI.EXE"),
            Some(IpcClientProfile::Tui)
        );
        // The name, not a prefix: a lookalike is still an unknown process.
        assert_eq!(classify_exe_basename("nrr-tui-helper.exe"), None);
        assert_eq!(classify_exe_basename("nrr-tui"), None);
    }

    #[test]
    fn browser_host_is_limited_to_its_own_non_privileged_profile() {
        // A basename is not authentication: an identically named process can
        // be launched by the same user. The profile must therefore stay narrow.
        assert_eq!(
            classify_exe_basename("nrr-browser-native-host.exe"),
            Some(IpcClientProfile::BrowserNative)
        );
        assert_eq!(
            classify_exe_basename("nrr-browser-native-host-copy.exe"),
            None
        );
    }

    #[test]
    fn whitelist_rejects_service_exe() {
        assert_eq!(classify_exe_basename("nrr-service.exe"), None);
        assert_eq!(classify_exe_basename("NRR-Service.exe"), None);
    }

    /// The names above are the SPELLING this build ships; this is the LINK to
    /// the identity that owns them. Renaming a role in the SSOT used to compile
    /// green here and lock every client out of the service — with the pair, one
    /// of the two fails and says which.
    #[test]
    fn every_admitted_role_is_classified_under_its_ssot_name() {
        for role in BinaryRole::ALL {
            let expected = match role {
                BinaryRole::Gui => Some(IpcClientProfile::GuiInteractive),
                BinaryRole::Tray => Some(IpcClientProfile::TrayLightweight),
                BinaryRole::Console => Some(IpcClientProfile::AdminConsole),
                BinaryRole::Tui => Some(IpcClientProfile::Tui),
                BinaryRole::Ctl => Some(IpcClientProfile::CtlAutomation),
                BinaryRole::Service => None,
            };
            assert_eq!(
                classify_exe_basename(role.windows_file_name()),
                expected,
                "{role:?} ({})",
                role.windows_file_name()
            );
        }
    }

    #[test]
    fn whitelist_rejects_arbitrary_exe() {
        assert_eq!(classify_exe_basename("powershell.exe"), None);
        assert_eq!(classify_exe_basename("cmd.exe"), None);
        assert_eq!(classify_exe_basename(""), None);
    }

    #[test]
    fn whitelist_is_case_insensitive() {
        assert_eq!(
            classify_exe_basename("NETRULEROUTER.EXE"),
            Some(IpcClientProfile::GuiInteractive)
        );
    }
}
