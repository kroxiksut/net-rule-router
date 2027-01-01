//! Re-establish app blocks removed by an explicit stop. Use the same keys as
//! the normal unresolved-link pass, so its adopt/retire transaction takes over.
//! No permits, executable searches, rule expansion or policy writes here.

use nrr_domain::protected_places::{protection_verdict, AppTarget, ProtectedPlaces, RuleEffect};
use nrr_platform_api::protected_places::ProtectedPlacesSource;
use nrr_platform_windows::{
    protected_places::WindowsProtectedPlaces, wfp::WfpSession, ProductionWindowsApi,
    WfpFilterAction,
};
use nrr_service_runtime::killswitch_codegen::{fail_closed_block_apps_for, KillSwitchProtocols};
use nrr_shared::{
    app_path::{AppPath, AppPathKind, PathStyle},
    rules_json::{from_canonical_string, AppPatternDto, CanonicalRulesJsonV1},
};
use nrr_storage::{
    managed_policy_transition::ManagedPolicyTransitionRepository, revision_hmac::HmacVerification,
    revisions::RevisionsRepository, route_bindings::RouteBindingsRepository,
};
use std::sync::Arc;

fn pinned_files(book: &CanonicalRulesJsonV1, places: &ProtectedPlaces) -> Vec<String> {
    let mut files = Vec::new();
    for rule in &book.secondary {
        if !rule.enabled || !rule.action.is_route() || rule.address_match.is_some() {
            continue;
        }
        let Some(app) = &rule.app_match else { continue };
        let AppPatternDto::Path { value } = &app.pattern else {
            continue;
        };
        let Ok(path) = AppPath::parse(value, PathStyle::Windows) else {
            continue;
        };
        if path.kind() != AppPathKind::File
            || path.profile_folder().is_some()
            || !matches!(
                value.as_bytes(),
                [b'a'..=b'z' | b'A'..=b'Z', b':', b'\\' | b'/', ..]
            )
            || protection_verdict(
                AppTarget::of_path(&path),
                RuleEffect::SecondaryRoute,
                places,
            )
            .is_refused()
        {
            continue;
        }
        files.push(path.as_str().to_owned());
    }
    files.sort_unstable();
    files.dedup();
    files
}

fn with_plan<T>(
    install: impl FnOnce(&[WfpFilterAction]) -> Result<T, String>,
) -> Result<T, String> {
    use nrr_platform_api::key_store::KeyStore;
    use nrr_platform_windows::key_store::WindowsDpapiKeyStore;
    use nrr_platform_windows::win32_ffi::console_session::interactive_user_sids;

    // First install, older schemas and unavailable stores still need the
    // normal bootstrap, including its integrity and recovery decisions.
    let Ok(mut db) = super::open_skipped_restart_cleanup_db() else {
        return install(&[]);
    };
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    if !matches!(
        ManagedPolicyTransitionRepository::independent_for_cleanup(&tx),
        Ok(true)
    ) {
        return install(&[]);
    }
    let bindings = RouteBindingsRepository::new(&tx);
    if !matches!(bindings.any_leak_guard_armed(), Ok(true)) {
        return install(&[]);
    }
    let Some(key) = WindowsDpapiKeyStore::default_systemprofile()
        .load()
        .map_err(|e| e.to_string())?
    else {
        return install(&[]);
    };
    let actions = blocks(
        &tx,
        key,
        interactive_user_sids(),
        &WindowsProtectedPlaces.protected_places(),
        |p| std::path::Path::new(p).is_file(),
    )?;
    install(&actions)
}

use nrr_platform_windows::service_control::{
    clear_startup_blocks, cover_startup, save_startup_blocks,
};
use nrr_platform_windows::win32_ffi::wfp_filter::StartupBlocks;
use std::time::{Duration, Instant};

/// StartService can return as soon as the dispatcher creates ServiceMain.
/// Hold a second, dynamic copy across that boundary. It has no durable keys
/// and cannot outlive this process, even on a failed dispatcher handshake.
pub(super) struct DispatchProtection {
    pub lockdown: Duration,
    blocks: StartupBlocks,
}

impl DispatchProtection {
    pub fn prepare() -> Result<Self, String> {
        // A direct SCM launch has no NRR caller to guard the data-tree walk.
        // A saved deny-only plan is supplementary. Never trust it as the new
        // policy or skip lockdown, key checks or the signed database read.
        let saved = cover_startup().unwrap_or_else(|error| {
            eprintln!("nrr-service: previous startup blocks unavailable: {error}");
            None
        });
        let started = Instant::now();
        crate::lock_down_data_tree()?;
        let lockdown = started.elapsed();
        let blocks =
            with_plan(|actions| StartupBlocks::install(actions).map_err(|e| e.to_string()))?;
        drop(saved);
        Ok(Self { lockdown, blocks })
    }
}

pub(super) fn save_for_next_start() -> Result<(), String> {
    with_plan(save_startup_blocks)
}

pub(super) fn arm(early: Option<DispatchProtection>) -> Result<(), String> {
    with_plan(|actions| {
        if actions.is_empty() {
            return Ok(());
        }
        let session =
            WfpSession::open(Arc::new(ProductionWindowsApi)).map_err(|e| e.to_string())?;
        session
            .execute_wfp_plan(actions)
            .map_err(|e| e.to_string())?;
        eprintln!("nrr-service: installed {} early app blocks", actions.len());
        Ok(())
    })?;
    if let Some(guard) = early {
        guard.blocks.release().map_err(|e| e.to_string())?;
    }
    if let Err(error) = clear_startup_blocks() {
        eprintln!("nrr-service: cannot retire the previous startup plan: {error}");
    }
    Ok(())
}

fn blocks(
    db: &rusqlite::Connection,
    key: Vec<u8>,
    users: Vec<String>,
    places: &ProtectedPlaces,
    is_file: impl Fn(&str) -> bool,
) -> Result<Vec<WfpFilterAction>, String> {
    let bindings = RouteBindingsRepository::new(db);
    let revisions = RevisionsRepository::with_signing_key(db, key);
    let pointers = revisions.verify_all_pointers().map_err(|e| e.to_string())?;
    let mut actions = Vec::new();
    for sid in users {
        let policy = bindings.load_for_sid(&sid).map_err(|e| e.to_string())?;
        if (policy.primary.is_none() && policy.secondary.is_none())
            || !policy.leak_protection.is_on()
            || !pointers
                .iter()
                .any(|(s, v)| s == &sid && *v == HmacVerification::Verified)
        {
            continue;
        }
        let Some(pointer) = revisions
            .get_active_pointer_for(&sid)
            .map_err(|e| e.to_string())?
        else {
            continue;
        };
        let Some(record) = revisions.get_active_for(&sid).map_err(|e| e.to_string())? else {
            continue;
        };
        if record.revision_id != pointer.revision_id
            || record.rules_json.len() > 4 * 1024 * 1024
            || revisions
                .verify_row_hmac(&record.revision_id)
                .map_err(|e| e.to_string())?
                != Some(HmacVerification::Verified)
        {
            continue;
        }
        let book = from_canonical_string(&record.rules_json).map_err(|e| e.to_string())?;
        let mut files = pinned_files(&book, places);
        let providers = bindings
            .load_link_provider_apps(&sid, "secondary")
            .map_err(|e| e.to_string())?;
        files.retain(|p| {
            !providers
                .iter()
                .any(|app| app.exe_path.eq_ignore_ascii_case(p))
                && is_file(p)
        });
        let guards = fail_closed_block_apps_for(
            &sid,
            &files,
            KillSwitchProtocols::from_bits(policy.kill_switch_protocols),
            policy.app_rules_take_all_addresses,
        );
        actions.extend(guards.into_iter().map(WfpFilterAction::AddFilter));
    }
    Ok(actions)
}

#[cfg(test)]
mod tests;
