//! Service start from the requesting process, before the SCM dispatcher exists.
use super::{
    clear_stay_stopped, is_already_running, map_service_error, Service, ServiceControlError,
};
use crate::types::{WfpAction, WfpFilterAction, WfpFilterSpec, WfpPrincipal};
use crate::win32_ffi::wfp_filter::StartupBlocks;
use std::io::{Read, Write};

const NAME: &str = "startup-apps-v1.json";
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_FILTERS: usize = 8192;

fn validate(spec: &WfpFilterSpec) -> Result<(), String> {
    let user = matches!(spec.principal(), WfpPrincipal::User(sid)
        if sid.starts_with("S-1-") && sid.len() <= 184
            && !crate::types::is_service_account_sid(sid)
            && sid[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    let file = spec.app_pattern.as_deref().is_some_and(|path| {
        matches!(
            path.as_bytes(),
            [b'A'..=b'Z' | b'a'..=b'z', b':', b'\\' | b'/', ..]
        ) && !path.contains(['\0', '*', '?'])
    });
    if spec.action != WfpAction::Block || !spec.is_app_guard_candidate() || !user || !file {
        return Err("expected only per-user application blocks".into());
    }
    Ok(())
}

/// Called by the service at deliberate stop, after policy writes have finished.
/// This is a deny-only handoff. It contains no signing key, permits or routes.
pub fn save_startup_blocks(actions: &[WfpFilterAction]) -> Result<(), String> {
    if actions.is_empty() {
        return clear_startup_blocks();
    }
    if actions.len() > MAX_FILTERS {
        return Err("too many startup blocks".into());
    }
    let mut blocks = Vec::with_capacity(actions.len());
    for action in actions {
        let WfpFilterAction::AddFilter(spec) = action else {
            return Err("unexpected startup action".into());
        };
        validate(spec)?;
        blocks.push(spec);
    }
    let bytes = serde_json::to_vec(&blocks).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("startup blocks exceed size limit".into());
    }
    let path = super::marker_in_data_root(NAME).ok_or("untrusted service folder")?;
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let base = super::program_data().map_err(|e| e.to_string())?;
    let mut file = crate::pinned_file::create_new(&base, &temp).map_err(|e| e.to_string())?;
    let result = (|| {
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        crate::trusted_location::open_admin_authored(&temp)?.ok_or("missing startup blocks")?;
        std::fs::rename(&temp, &path).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Discard the previous stop's handoff only after a fresh policy is armed.
pub fn clear_startup_blocks() -> Result<(), String> {
    let Some(path) = super::marker_in_data_root(NAME) else {
        return Ok(());
    };
    if crate::trusted_location::open_admin_authored(&path)?.is_some() {
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// No database access until service lockdown. Only the administrator-authored
/// handoff can contribute temporary denies, never an untrusted input file.
pub fn cover_startup() -> Result<Option<StartupBlocks>, String> {
    let path = super::service_data_root()
        .map_err(|e| e.to_string())?
        .join(NAME);
    let Some(file) = crate::trusted_location::open_admin_authored(&path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("startup blocks exceed size limit".into());
    }
    let rows: Vec<WfpFilterSpec> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if rows.is_empty() || rows.len() > MAX_FILTERS {
        return Err("invalid startup block count".into());
    }
    let mut actions = Vec::with_capacity(rows.len());
    for spec in rows {
        validate(&spec)?;
        actions.push(WfpFilterAction::AddFilter(spec));
    }
    StartupBlocks::install(&actions)
        .map(Some)
        .map_err(|e| e.to_string())
}

trait ColdStart {
    type Cover;
    fn cover(&self) -> Result<Self::Cover, ServiceControlError>;
    fn submit(&self) -> Result<(), ServiceControlError>;
}

fn cold_start(scm: impl ColdStart) -> Result<(), ServiceControlError> {
    // StartService may release the caller as soon as the dispatcher connects.
    // The dispatcher acquires its own cover before registering with SCM.
    let _cover = scm.cover()?;
    scm.submit()
}

pub(super) fn request(service: &Service) -> Result<(), ServiceControlError> {
    cold_start(service)
}

impl ColdStart for &Service {
    type Cover = Option<StartupBlocks>;
    fn cover(&self) -> Result<Self::Cover, ServiceControlError> {
        if !crate::win32_ffi::console_session::current_process_elevated() {
            // Preserve ordinary SCM start rights. The service still arms its
            // own guard before dispatch under its system account.
            return Ok(None);
        }
        cover_startup().map_err(|detail| ServiceControlError::Mechanism { detail })
    }
    fn submit(&self) -> Result<(), ServiceControlError> {
        // An asked-for start outranks an earlier "stay stopped".
        clear_stay_stopped();
        match self.start::<&str>(&[]) {
            Ok(()) => Ok(()),
            Err(e) if is_already_running(&e) => Ok(()),
            Err(e) => Err(match map_service_error(e) {
                ServiceControlError::Mechanism { detail } => ServiceControlError::Mechanism {
                    detail: format!("start: {detail}"),
                },
                other => other,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[derive(Default)]
    struct Scm {
        blocked: Cell<bool>,
        submitted: Cell<bool>,
        bfe_failed: bool,
        request_failed: bool,
    }

    struct Lease<'a>(&'a Cell<bool>);
    impl Drop for Lease<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }

    impl<'a> ColdStart for &'a Scm {
        type Cover = Lease<'a>;
        fn cover(&self) -> Result<Self::Cover, ServiceControlError> {
            if self.bfe_failed {
                return Err(ServiceControlError::Mechanism {
                    detail: "BFE unavailable".into(),
                });
            }
            self.blocked.set(true);
            Ok(Lease(&self.blocked))
        }
        fn submit(&self) -> Result<(), ServiceControlError> {
            self.submitted.set(true);
            assert!(
                self.blocked.get(),
                "first browser datagram escaped while StartService was pending"
            );
            if self.request_failed {
                return Err(ServiceControlError::AccessDenied);
            }
            Ok(())
        }
    }

    #[test]
    fn first_browser_packet_during_scm_request_is_covered_even_if_start_fails() {
        for request_failed in [false, true] {
            let scm = Scm {
                request_failed,
                ..Default::default()
            };
            assert_eq!(cold_start(&scm).is_err(), request_failed);
            assert!(scm.submitted.get());
            assert!(!scm.blocked.get(), "caller left a block after the request");
        }
    }

    #[test]
    fn failed_application_cover_must_not_submit_an_unprotected_request() {
        let scm = Scm {
            bfe_failed: true,
            ..Default::default()
        };
        assert!(cold_start(&scm).is_err());
        assert!(!scm.submitted.get());
    }
}
