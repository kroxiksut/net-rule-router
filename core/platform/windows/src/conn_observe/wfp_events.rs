//! Connection observation via WFP `FwpmNetEventSubscribe4`, with version 1
//! on Windows builds that do not support version 4.
//!
//! Subscribes to the same WFP engine the apply pipeline drives and receives
//! a [`ConnectionObservation`] for every classified connection — natively
//! carrying the initiating **process image path** (`appId`) and an allow/block
//! **verdict**, neither of which the DNS observer nor a bare ETW-TCPIP trace
//! provides. WFP identifies the flow by image path, not PID, so
//! [`ConnectionObservation::pid`] is `0` here; the process path is the handle.
//!
//! ## How events are generated
//!
//! `FwpmEngineSetOption0(FWPM_ENGINE_COLLECT_NET_EVENTS = 1)` turns on net-event
//! collection; drops are then reported regardless. Permitted connections need
//! the `CLASSIFY_ALLOW` keyword on top, which costs one event per permitted
//! classify of every process on the host — see [`NetEventScope`] for when that
//! is worth asking for. The engine invokes our C-ABI callback on its own worker
//! threads — there is no `ProcessTrace`-style pump to run.
//!
//! **HW-tuning knob (documented risk):** on hosts where the inbox firewall has
//! no permit filter that hard-permits a given flow, `CLASSIFY_ALLOW` events may
//! not fire for it. The fix is to add one low-weight `PERMIT` observe-filter at
//! `ALE_AUTH_CONNECT_V4`/`_V6`; that is deliberately NOT done here so this
//! diagnostic never perturbs the live routing/kill-switch filter set. The
//! `etw_tcpip` backend captures every connect unconditionally as the fallback.
//!
//! All `unsafe` is FFI confined to this file (per the crate's `unsafe` policy);
//! none of it contains business logic.

#![cfg(target_os = "windows")]
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use windows::core::{s, w, GUID, PWSTR};
use windows::Win32::Foundation::{
    LocalFree, ERROR_CALL_NOT_IMPLEMENTED, ERROR_NOT_SUPPORTED, HANDLE, HLOCAL,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineGetOption0, FwpmEngineOpen0, FwpmEngineSetOption0,
    FwpmFilterGetById0, FwpmFreeMemory0, FwpmLayerGetByKey0, FwpmNetEventSubscribe1,
    FwpmNetEventUnsubscribe0, FWPM_CONDITION_NET_EVENT_TYPE, FWPM_ENGINE_COLLECT_NET_EVENTS,
    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_NET_EVENT2,
    FWPM_NET_EVENT5, FWPM_NET_EVENT_CALLBACK4, FWPM_NET_EVENT_ENUM_TEMPLATE0,
    FWPM_NET_EVENT_FLAG_APP_ID_SET, FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET,
    FWPM_NET_EVENT_FLAG_IP_VERSION_SET, FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET,
    FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET, FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET,
    FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET, FWPM_NET_EVENT_FLAG_USER_ID_SET,
    FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW, FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE,
    FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_DIRECTION_OUTBOUND, FWP_IP_VERSION_V4, FWP_IP_VERSION_V6,
    FWP_MATCH_EQUAL, FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::PSID;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use super::{
    ConnectionObservation, ConnectionObservationSource, ConnectionProgress, ConnectionVerdict,
    TransportProtocol,
};
use crate::error::PlatformError;
use crate::win32_ffi::wfp_sublayer::{NRR_PROVIDER_GUID, NRR_SUBLAYER_GUID};

/// Hard cap on buffered observations between drains — a connection storm
/// cannot grow the buffer without bound (the consumer drains every few s).
const BUFFER_CAP: usize = 8192;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

type Buffer = Arc<Mutex<Vec<ConnectionObservation>>>;

type Subscribe4 = unsafe extern "system" fn(
    HANDLE,
    *const FWPM_NET_EVENT_SUBSCRIPTION0,
    FWPM_NET_EVENT_CALLBACK4,
    *const c_void,
    *mut HANDLE,
) -> u32;

fn resolve_subscribe4() -> Option<Subscribe4> {
    // SAFETY: fwpuclnt.dll is already linked by the version 1 and engine
    // imports above, so its handle remains valid for the process lifetime.
    // The exported address has the Subscribe4 system ABI from fwpmu.h.
    unsafe {
        let module = GetModuleHandleW(w!("fwpuclnt.dll")).ok()?;
        let address = GetProcAddress(module, s!("FwpmNetEventSubscribe4"))?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            Subscribe4,
        >(address))
    }
}

struct CallbackContext {
    buffer: Buffer,
    connect_v4: Option<u16>,
    connect_v6: Option<u16>,
}

const PERMIT_ENDPOINT_FIELDS: u32 = FWPM_NET_EVENT_FLAG_IP_VERSION_SET
    | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET
    | FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
    | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
    | FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET
    | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET;
const TCP_IDENTITY_FIELDS: u32 = FWPM_NET_EVENT_FLAG_APP_ID_SET | FWPM_NET_EVENT_FLAG_USER_ID_SET;
// fwpmtypes.h; windows 0.58 does not expose this flag.
const FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET: u32 = 0x200;
// WFP net-event callbacks can carry FWP_DIRECTION_OUT (0x3901) in
// msFwpDirection, in addition to the generic FWP_DIRECTION_OUTBOUND value.
const FWP_NET_EVENT_DIRECTION_OUT: u32 = 0x3901;

/// The machine-wide engine options this process changed, as they were before.
/// Kept outside the observer because putting them back must not depend on who
/// still holds an `Arc` to it at exit: `Drop` on a source the consumer threads
/// still reference never runs, and the setting would outlive the service.
static PRIOR_ENGINE_OPTIONS: OnceLock<(Option<u32>, Option<u32>)> = OnceLock::new();
/// One restore per process, whoever gets there first.
static ENGINE_OPTIONS_RESTORED: AtomicBool = AtomicBool::new(false);

/// File name of the note left beside the filter ledger recording what the
/// engine options held before this process changed them.
///
/// A process that is killed rather than stopped never runs its restore, and the
/// next one cannot know what to put back — the previous value lives only in the
/// memory that just died. Writing it down is what lets `cleanup` and the
/// uninstall sweep undo a change made by an instance that is long gone.
const PRIOR_OPTIONS_FILE: &str = "wfp-engine-options.prior";

fn prior_options_path() -> Option<std::path::PathBuf> {
    nrr_platform_api::paths::production_data_root().map(|root| root.join(PRIOR_OPTIONS_FILE))
}

/// Remember, on disk, what the options held before we touched them.
fn write_prior_options_note(prior: (Option<u32>, Option<u32>)) {
    let Some(path) = prior_options_path() else {
        return;
    };
    let mut body = String::new();
    if let Some(v) = prior.0 {
        body.push_str(&format!("collect={v}\n"));
    }
    if let Some(v) = prior.1 {
        body.push_str(&format!("keywords={v}\n"));
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, body) {
        tracing::warn!(
            target: "nrr::conn-observe",
            msg_key = "win-conn-observe-prior-options-write-failed",
            error = %e,
            "could not record the previous WFP engine options; a hard kill would leave them changed",
        );
    }
}

/// Read back a note a previous instance left. `None` when there is none.
fn read_prior_options_note() -> Option<(Option<u32>, Option<u32>)> {
    let text = std::fs::read_to_string(prior_options_path()?).ok()?;
    let mut prior = (None, None);
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let Ok(parsed) = value.trim().parse::<u32>() else {
            continue;
        };
        match key.trim() {
            "collect" => prior.0 = Some(parsed),
            "keywords" => prior.1 = Some(parsed),
            _ => {}
        }
    }
    (prior != (None, None)).then_some(prior)
}

fn clear_prior_options_note() {
    if let Some(path) = prior_options_path() {
        let _ = std::fs::remove_file(path);
    }
}

/// Hand the machine-wide Base Filtering Engine options this process changed
/// back to their previous values.
///
/// Call it on the service's stop path: leaving `COLLECT_NET_EVENTS` on makes
/// BFE go on recording every classify for every process on the host, for as
/// long as Windows runs, with nobody left to consume the events. Safe to call
/// repeatedly and from a path that owns no observer — it opens its own
/// short-lived engine handle. A no-op when nothing was changed.
pub fn restore_engine_options() {
    // This process's own change if it made one; otherwise the note a previous
    // instance left before it was killed. The second case is the whole point:
    // `cleanup` and the uninstall sweep run in a fresh process that changed
    // nothing and would otherwise have nothing to put back.
    // No record at all means no instance of ours changed anything: the note is
    // on disk before the option is touched, so an option found on without one
    // belongs to someone else and stays as it is.
    let Some(prior) = PRIOR_ENGINE_OPTIONS
        .get()
        .copied()
        .filter(|p| *p != (None, None))
        .or_else(read_prior_options_note)
    else {
        return;
    };
    // NOT latched here. Claiming the restore before the engine has even been
    // opened means one failed open — a wedged BFE, the documented reason this
    // project budgets its WFP calls at all — permanently short-circuits every
    // later attempt, including the observer's own `drop`. The machine is then
    // left collecting a net event for every classify of every process, with
    // nobody reading them. The latch is set once the options are actually back.
    if ENGINE_OPTIONS_RESTORED.load(Ordering::Acquire) {
        return;
    }
    let mut engine = HANDLE::default();
    // SAFETY: same open as `start`; the handle is closed below on every path.
    let code = unsafe {
        FwpmEngineOpen0(
            windows::core::PCWSTR(std::ptr::null()),
            RPC_C_AUTHN_WINNT,
            None,
            None,
            &mut engine,
        )
    };
    if code != 0 {
        tracing::warn!(
            target: "nrr::conn-observe",
            msg_key = "win-conn-observe-reopen-failed",
            code,
            "could not reopen WFP to hand the machine-wide net-event options back",
        );
        return;
    }
    // SAFETY: `engine` is the handle just opened and is closed right after.
    unsafe {
        restore_engine_options_with(engine, prior);
        let _ = FwpmEngineClose0(engine);
    }
    ENGINE_OPTIONS_RESTORED.store(true, Ordering::Release);
    clear_prior_options_note();
}

/// What the machine-wide options should be handed back to when this observer
/// stops: per option, what a PREVIOUS instance recorded before it changed it,
/// else what this one is about to change. `None` = not ours, never touched.
///
/// The note is written before any option is changed, so "found on, nothing
/// recorded" cannot be a killed instance of ours — only another product.
fn restore_target(
    note: Option<(Option<u32>, Option<u32>)>,
    changed_collect: Option<u32>,
    changed_keywords: Option<u32>,
) -> (Option<u32>, Option<u32>) {
    let (noted_collect, noted_keywords) = note.unwrap_or((None, None));
    (
        noted_collect.or(changed_collect),
        noted_keywords.or(changed_keywords),
    )
}

/// Whether an option reading `found` needs a write to hold `wanted`, and the
/// value to hand back afterwards. An unreadable option is still written but
/// has no known previous value, so nothing goes back.
fn planned_change(found: Option<u32>, wanted: u32) -> (bool, Option<u32>) {
    match found {
        Some(value) if value == wanted => (false, None),
        found => (true, found),
    }
}

/// Put both options back over an already-open engine handle.
///
/// # Safety
/// `engine` must be an open WFP management handle.
unsafe fn restore_engine_options_with(engine: HANDLE, prior: (Option<u32>, Option<u32>)) {
    restore_uint32_option(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, prior.0, 1);
    restore_uint32_option(
        engine,
        FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
        prior.1,
        FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW,
    );
}

/// What this observer asks the Base Filtering Engine to record.
///
/// Both settings are MACHINE-WIDE, and the second one is expensive out of all
/// proportion to what it buys: `CLASSIFY_ALLOW` makes BFE write an event for
/// every PERMITTED classify of every process on the host.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetEventScope {
    /// Drops only — reported as soon as collection is on. Everything
    /// downstream branches on a BLOCK verdict; permitted connections come from
    /// the ETW backend, which reports every connect with its pid anyway.
    DropsOnly,
    /// Drops plus allows. Only worth its cost when nothing else reports
    /// connections at all — the WFP-only diagnostic backend.
    DropsAndAllows,
}

/// A running WFP net-event subscription. Events arrive on WFP's own threads
/// into [`Self`]'s buffer; [`ConnectionObservationSource::drain`] empties it.
pub struct WfpConnectionObserver {
    buffer: Buffer,
    engine_raw: u64,
    events_raw: u64,
    /// Owned callback context handed to WFP; reclaimed after unsubscribe.
    ctx: *mut c_void,
    /// One unsubscribe, whoever asks first — the teardown step or `Drop`.
    stopped: AtomicBool,
}

// The raw handles and callback context are owned by this struct (closed once).
// The context has immutable layer ids and a mutex-protected buffer.
unsafe impl Send for WfpConnectionObserver {}
unsafe impl Sync for WfpConnectionObserver {}

impl ConnectionObservationSource for WfpConnectionObserver {
    fn drain(&self) -> Vec<ConnectionObservation> {
        // The attribution below asks the engine about each dropping filter, and
        // after `shutdown` the handle is closed — a value Windows is free to
        // hand to the next open in this process. A tick that arrives after the
        // stop gets nothing rather than a question put to a stranger.
        if self.stopped.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut out = match self.buffer.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(_) => Vec::new(),
        };
        // Attribute each DROP to NetRuleRouter vs a foreign WFP filter here, off
        // the WFP callback thread — so the trace can say "blocked by another
        // component" and never blame NRR for a firewall / antivirus drop.
        let engine = HANDLE(self.engine_raw as usize as *mut c_void);
        // Attribution memo for THIS batch only. WFP hands out runtime filter ids
        // from a reused pool, and a reconcile retires thousands of filters at a
        // time — a memo that outlived the batch would answer for a filter that
        // no longer exists.
        let mut resolved: HashMap<u64, Option<(bool, Option<u64>)>> = HashMap::new();
        for obs in out.iter_mut() {
            if obs.verdict == ConnectionVerdict::Block {
                if let Some(fid) = obs.drop_filter_id {
                    let owner = *resolved
                        .entry(fid)
                        .or_insert_with(|| resolve_owner(engine, fid));
                    obs.blocked_by_nrr = owner.map(|(is_ours, _)| is_ours);
                    obs.nrr_drop_spec_id = owner.and_then(|(_, spec_id)| spec_id);
                }
            }
        }
        out
    }
}

impl WfpConnectionObserver {
    /// Open a WFP engine, enable net-event collection (drops + allows), and
    /// subscribe. Returns an error (and leaves nothing running) on any setup
    /// failure — the caller degrades to no connection observation.
    pub fn start(scope: NetEventScope) -> Result<Self, PlatformError> {
        let buffer: Buffer = Arc::new(Mutex::new(Vec::new()));

        // ── Open a dedicated engine session for the subscription lifetime. ──
        let mut engine = HANDLE::default();
        // SAFETY: `FwpmEngineOpen0` writes a valid HANDLE on success; null
        // servername selects the local machine, `RPC_C_AUTHN_WINNT` is the
        // documented auth mode, `None` selects default auth identity/session.
        let code = unsafe {
            FwpmEngineOpen0(
                windows::core::PCWSTR(std::ptr::null()),
                RPC_C_AUTHN_WINNT,
                None,
                None,
                &mut engine,
            )
        };
        if code != 0 {
            return Err(PlatformError::Win32 {
                operation: "FwpmEngineOpen0(conn-observe)",
                code,
                message: format!("Win32 error 0x{code:08X}"),
            });
        }

        // ── Enable net-event collection + ask for CLASSIFY_ALLOW events. ──
        // Both are MACHINE-WIDE and outlive this process inside the Base
        // Filtering Engine: collection makes BFE record every classify for
        // every process on the host. Read first, so teardown can hand the
        // machine back the way it was found.
        // SAFETY: each call passes a stack `FWP_VALUE0` (UINT32) by const ptr,
        // valid for the call; `engine` is the just-opened handle.
        // What a previous instance found before IT turned these on. It outranks
        // what we read now: finding them already on usually means an instance
        // that was killed never put them back, not that another product owns
        // them.
        let note = read_prior_options_note();
        let (write_collect, changed_collect) = planned_change(
            unsafe { get_uint32_option(engine, FWPM_ENGINE_COLLECT_NET_EVENTS) },
            1,
        );
        let (write_keywords, changed_keywords) = match scope {
            NetEventScope::DropsAndAllows => planned_change(
                unsafe { get_uint32_option(engine, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS) },
                FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW,
            ),
            NetEventScope::DropsOnly => (false, None),
        };
        let prior = restore_target(note, changed_collect, changed_keywords);
        // Say it out loud: the alternative is reading a file only SYSTEM can
        // open to find out whether a stop will hand the machine back.
        tracing::info!(
            target: "nrr::conn-observe",
            msg_key = "win-conn-observe-options-restore-plan",
            source = if note.is_some() {
                "note-from-an-earlier-instance"
            } else if prior != (None, None) {
                "we-changed-it"
            } else {
                "not-ours-left-alone"
            },
            collect_restores_to = prior.0,
            keywords_restore_to = prior.1,
            "machine-wide net-event options: what the stop will hand back",
        );
        let _ = PRIOR_ENGINE_OPTIONS.set(prior);
        // Before the change, so a kill between the two cannot leave an option
        // on with nothing on disk to say it was ours.
        if prior != (None, None) {
            write_prior_options_note(prior);
        }
        let opt1 = if write_collect {
            unsafe { set_uint32_option(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, 1) }
        } else {
            0
        };
        let opt2 = if write_keywords {
            unsafe {
                set_uint32_option(
                    engine,
                    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS,
                    FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW,
                )
            }
        } else {
            0
        };
        if opt1 != 0 || opt2 != 0 {
            // SAFETY: `engine` is open; undo whatever did take, then close.
            unsafe {
                restore_engine_options_with(engine, prior);
                let _ = FwpmEngineClose0(engine);
            }
            let code = if opt1 != 0 { opt1 } else { opt2 };
            return Err(PlatformError::Win32 {
                operation: "FwpmEngineSetOption0(collect-net-events)",
                code,
                message: format!("Win32 error 0x{code:08X}"),
            });
        }

        let (connect_v4, connect_v6) = if scope == NetEventScope::DropsAndAllows {
            (
                runtime_layer_id(engine, &FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                runtime_layer_id(engine, &FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            )
        } else {
            (None, None)
        };
        let ctx = Box::into_raw(Box::new(CallbackContext {
            buffer: Arc::clone(&buffer),
            connect_v4,
            connect_v6,
        }))
        .cast::<c_void>();

        // Filtered in the kernel where one condition can say it, so the
        // callback is not woken for IKE/IPsec/LPM traffic; the callback
        // filters again either way.
        let mut condition = subscription_event_type(scope).map(event_type_condition);
        let filtered = condition.is_some();
        let mut template = FWPM_NET_EVENT_ENUM_TEMPLATE0 {
            startTime: Default::default(),
            endTime: Default::default(),
            numFilterConditions: 0,
            filterCondition: std::ptr::null_mut(),
        };
        if let Some(c) = condition.as_mut() {
            template.numFilterConditions = 1;
            template.filterCondition = c;
        }
        let mut subscribe4 = resolve_subscribe4();
        let mut subscribe = |enum_template: *mut FWPM_NET_EVENT_ENUM_TEMPLATE0,
                             handle: &mut HANDLE| {
            let subscription = FWPM_NET_EVENT_SUBSCRIPTION0 {
                enumTemplate: enum_template,
                flags: 0,
                sessionKey: GUID::zeroed(),
            };
            // SAFETY: `engine` is open; `subscription` and the template it
            // points to live on this stack for the call; the callback is a
            // static C-ABI fn; `ctx` points to the boxed context kept valid
            // until drop.
            unsafe {
                if let Some(newer) = subscribe4 {
                    let result = newer(
                        engine,
                        &subscription,
                        Some(net_event_callback4),
                        ctx,
                        handle,
                    );
                    if result != ERROR_NOT_SUPPORTED.0 && result != ERROR_CALL_NOT_IMPLEMENTED.0 {
                        return result;
                    }
                    subscribe4 = None;
                    *handle = HANDLE::default();
                }
                FwpmNetEventSubscribe1(
                    engine,
                    &subscription,
                    Some(net_event_callback),
                    Some(ctx as *const c_void),
                    handle,
                )
            }
        };
        let mut events_handle = HANDLE::default();
        let mut sub = if filtered {
            subscribe(&mut template, &mut events_handle)
        } else {
            subscribe(std::ptr::null_mut(), &mut events_handle)
        };
        if sub != 0 && filtered {
            // The template only saves wake-ups; losing observation over it
            // would cost far more.
            tracing::warn!(
                target: "nrr::conn-observe",
                code = sub,
                "WFP refused the net-event type template; subscribing unfiltered",
            );
            events_handle = HANDLE::default();
            sub = subscribe(std::ptr::null_mut(), &mut events_handle);
        }
        let operation = if subscribe4.is_some() {
            "FwpmNetEventSubscribe4"
        } else {
            "FwpmNetEventSubscribe1"
        };
        if sub != 0 {
            // SAFETY: reclaim the boxed context, put the machine-wide options
            // back and close the engine; nothing else holds either.
            unsafe {
                drop(Box::from_raw(ctx.cast::<CallbackContext>()));
                restore_engine_options_with(engine, prior);
                let _ = FwpmEngineClose0(engine);
            }
            return Err(PlatformError::Win32 {
                operation,
                code: sub,
                message: format!("Win32 error 0x{sub:08X}"),
            });
        }

        tracing::info!(
            target: "nrr::conn-observe",
            msg_key = "win-conn-observe-started",
            operation,
            "WFP net-event connection observer started",
        );
        Ok(Self {
            buffer,
            engine_raw: engine.0 as usize as u64,
            events_raw: events_handle.0 as usize as u64,
            ctx,
            stopped: AtomicBool::new(false),
        })
    }
}

fn runtime_layer_id(engine: HANDLE, key: &GUID) -> Option<u16> {
    let mut layer = std::ptr::null_mut::<FWPM_LAYER0>();
    // SAFETY: the caller owns the open engine. WFP owns a successful output
    // allocation until it is released through FwpmFreeMemory0.
    unsafe {
        if FwpmLayerGetByKey0(engine, key, &mut layer) != 0 || layer.is_null() {
            return None;
        }
        let id = (*layer).layerId;
        let mut allocation = layer.cast::<c_void>();
        FwpmFreeMemory0(&mut allocation);
        Some(id)
    }
}

/// Resolve whether WFP filter `fid` belongs to NetRuleRouter, and — when it
/// does — its decoded NRR codegen spec id. Ownership test:
/// `subLayerKey == NRR_SUBLAYER_GUID` — every filter we add (rule
/// permits, kill-switch pins, fail-closed blocks, DoH lockdown) is created
/// in our sub-layer, while `providerKey` is left null (no BFE provider
/// object is registered); comparing the null `providerKey` against
/// [`NRR_PROVIDER_GUID`] alone would misclassify every one of our own
/// drops as `foreign`, so the provider comparison is kept only as a
/// forward-compatible fallback. The spec id comes from `filterKey` via
/// [`filter_id_from_guid`] — `None` when the guid does not carry our
/// namespace signature (a foreign filter, or one predating the
/// id-encoding scheme). Returns `None` when the lookup fails — so
/// a drop is NEVER falsely attributed to NetRuleRouter. Runs on the
/// consumer's drain thread, not the WFP callback thread.
fn resolve_owner(engine: HANDLE, fid: u64) -> Option<(bool, Option<u64>)> {
    let mut filter_ptr: *mut FWPM_FILTER0 = std::ptr::null_mut();
    // SAFETY: `engine` is an open WFP management handle; on success
    // `FwpmFilterGetById0` writes a heap `FWPM_FILTER0` pointer we free below.
    let code = unsafe { FwpmFilterGetById0(engine, fid, &mut filter_ptr) };
    if code != 0 || filter_ptr.is_null() {
        return None;
    }
    // SAFETY: on success `filter_ptr` is a valid `FWPM_FILTER0`; `providerKey`
    // is either null or points to a `GUID` valid for this allocation;
    // `subLayerKey` and `filterKey` are stored by value.
    let (is_ours, filter_key) = unsafe {
        let pk = (*filter_ptr).providerKey;
        let is_ours = (*filter_ptr).subLayerKey == NRR_SUBLAYER_GUID
            || (!pk.is_null() && *pk == NRR_PROVIDER_GUID);
        (is_ours, (*filter_ptr).filterKey)
    };
    // SAFETY: free the buffer WFP allocated; we do not touch `filter_ptr` after.
    unsafe {
        FwpmFreeMemory0(&mut (filter_ptr as *mut c_void));
    }
    let spec_id = crate::win32_ffi::wfp_filter::filter_id_from_guid(&filter_key)
        .map(|id| id.raw)
        .filter(|_| is_ours);
    Some((is_ours, spec_id))
}

impl WfpConnectionObserver {
    /// Unsubscribe, hand the machine-wide engine options back and close the
    /// engine — without waiting for `Drop`.
    ///
    /// `Drop` is not something the stop path may rely on: the consumer threads
    /// hold their own `Arc` to this source, and a source still referenced when
    /// the process exits is never dropped. A live subscription at exit leaves
    /// BFE calling into a dead process, and the options on.
    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        let engine = HANDLE(self.engine_raw as usize as *mut c_void);
        let events = HANDLE(self.events_raw as usize as *mut c_void);
        // Order is load-bearing: stop the callback first, so no event arrives
        // against a half-torn-down subscription; hand the machine-wide options
        // back while there is still a handle to hand them back WITH; close
        // last. Closing first would leave BFE recording every classify on the
        // host for as long as it runs.
        // SAFETY: both handles came from successful opens in `start`; the boxed
        // context is reclaimed last, after this subscription is closed.
        let prior = PRIOR_ENGINE_OPTIONS.get().copied().unwrap_or((None, None));
        let restore_here =
            prior != (None, None) && !ENGINE_OPTIONS_RESTORED.swap(true, Ordering::AcqRel);
        unsafe {
            let _ = FwpmNetEventUnsubscribe0(engine, events);
            if restore_here {
                restore_engine_options_with(engine, prior);
                clear_prior_options_note();
            }
            let _ = FwpmEngineClose0(engine);
            drop(Box::from_raw(self.ctx.cast::<CallbackContext>()));
        }
        tracing::info!(
            target: "nrr::conn-observe",
            msg_key = "win-conn-observe-stopped",
            "WFP net-event connection observer stopped",
        );
    }
}

impl Drop for WfpConnectionObserver {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Build a `FWP_VALUE0` holding a UINT32 and set it as an engine option.
///
/// # Safety
/// `engine` must be an open WFP engine handle.
unsafe fn set_uint32_option(
    engine: HANDLE,
    option: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ENGINE_OPTION,
    value: u32,
) -> u32 {
    let v = FWP_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_VALUE0_0 { uint32: value },
    };
    FwpmEngineSetOption0(engine, option, &v)
}

/// Read a UINT32 engine option. `None` when the call fails or the engine
/// answers with another type - an unreadable option is one we must not pretend
/// to know the previous value of.
///
/// # Safety
/// `engine` must be an open WFP management handle.
unsafe fn get_uint32_option(
    engine: HANDLE,
    option: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ENGINE_OPTION,
) -> Option<u32> {
    let mut value: *mut FWP_VALUE0 = std::ptr::null_mut();
    if FwpmEngineGetOption0(engine, option, &mut value) != 0 || value.is_null() {
        return None;
    }
    let read = if (*value).r#type == FWP_UINT32 {
        Some((*value).Anonymous.uint32)
    } else {
        None
    };
    FwpmFreeMemory0(&mut (value as *mut c_void));
    read
}

/// Put a machine-wide engine option back, but only while it still holds the
/// value this process wrote: something else may have taken it over since, and
/// overwriting that would break a component we know nothing about.
///
/// # Safety
/// `engine` must be an open WFP management handle.
unsafe fn restore_uint32_option(
    engine: HANDLE,
    option: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ENGINE_OPTION,
    prior: Option<u32>,
    written: u32,
) {
    let Some(prior) = prior else {
        return;
    };
    if get_uint32_option(engine, option) != Some(written) {
        return;
    }
    let code = set_uint32_option(engine, option, prior);
    if code != 0 {
        tracing::warn!(
            target: "nrr::conn-observe",
            msg_key = "win-conn-observe-restore-failed",
            code,
            "could not hand a machine-wide WFP engine option back to its previous value",
        );
    }
}

/// C-ABI WFP net-event callback. Maps a classified connection (IPv4 or IPv6)
/// into a [`ConnectionObservation`] and buffers it. v6 connections are
/// captured for leak visibility — NRR routes none of them in Free, so their
/// egress resolves as unknown downstream (the v6-leak signal).
unsafe extern "system" fn net_event_callback(context: *mut c_void, event: *const FWPM_NET_EVENT2) {
    // SAFETY: forwarded as the engine handed them: our live context and an
    // event valid for this call, or nulls.
    crate::callback_guard::contain_panic("wfp-net-event", || unsafe {
        handle_net_event(context, event)
    });
}

unsafe extern "system" fn net_event_callback4(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    crate::callback_guard::contain_panic("wfp-net-event", || unsafe {
        // SAFETY: WFP owns a non-null event and its referenced payload for the
        // callback duration. Copy only fields used by the shared decoder.
        let Some(event) = event.as_ref() else { return };
        let mut common = FWPM_NET_EVENT2 {
            r#type: event.r#type,
            ..Default::default()
        };
        match event.r#type {
            FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => {
                common.Anonymous.classifyAllow = event.Anonymous.classifyAllow;
            }
            FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => {
                common.Anonymous.classifyDrop = event.Anonymous.classifyDrop;
            }
            _ => return,
        }
        let from = &event.header;
        let to = &mut common.header;
        to.timeStamp = from.timeStamp;
        to.flags = from.flags;
        to.ipVersion = from.ipVersion;
        to.ipProtocol = from.ipProtocol;
        to.localPort = from.localPort;
        to.remotePort = from.remotePort;
        to.scopeId = from.scopeId;
        to.appId = from.appId;
        to.userId = from.userId;
        match from.ipVersion {
            FWP_IP_VERSION_V4 => {
                to.Anonymous1.localAddrV4 = from.Anonymous1.localAddrV4;
                to.Anonymous2.remoteAddrV4 = from.Anonymous2.remoteAddrV4;
            }
            FWP_IP_VERSION_V6 => {
                to.Anonymous1.localAddrV6 = from.Anonymous1.localAddrV6;
                to.Anonymous2.remoteAddrV6 = from.Anonymous2.remoteAddrV6;
            }
            _ => return,
        }
        handle_net_event(context, &common);
    });
}

unsafe fn handle_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT2) {
    if context.is_null() || event.is_null() {
        return;
    }
    let ev = &*event;
    // Checked before any decoding: most foreign types never get this far.
    let Some(verdict) = classify_verdict(ev.r#type) else {
        return;
    };
    let h = &ev.header;
    let context = &*context.cast::<CallbackContext>();
    let tcp_permit = verdict == ConnectionVerdict::Permit && h.ipProtocol == IPPROTO_TCP;
    let missing_protocol = h.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET == 0;
    let missing_endpoints = h.flags & PERMIT_ENDPOINT_FIELDS != PERMIT_ENDPOINT_FIELDS;
    if (verdict == ConnectionVerdict::Permit && missing_protocol)
        || (tcp_permit && missing_endpoints)
    {
        return;
    }

    let protocol = match h.ipProtocol {
        IPPROTO_TCP => TransportProtocol::Tcp,
        IPPROTO_UDP => TransportProtocol::Udp,
        other => TransportProtocol::Other(other),
    };

    // Addresses by family. WFP stores v4 as a host-order u32 (`Ipv4Addr::from`
    // reads the high byte as the first octet); v6 as a 16-byte array in order.
    let (local_ip, remote_ip): (IpAddr, IpAddr) = if h.ipVersion == FWP_IP_VERSION_V4 {
        (
            IpAddr::V4(Ipv4Addr::from(h.Anonymous1.localAddrV4)),
            IpAddr::V4(Ipv4Addr::from(h.Anonymous2.remoteAddrV4)),
        )
    } else if h.ipVersion == FWP_IP_VERSION_V6 {
        (
            IpAddr::V6(Ipv6Addr::from(h.Anonymous1.localAddrV6.byteArray16)),
            IpAddr::V6(Ipv6Addr::from(h.Anonymous2.remoteAddrV6.byteArray16)),
        )
    } else {
        return;
    };
    let local = SocketAddr::new(local_ip, h.localPort);
    let remote = SocketAddr::new(remote_ip, h.remotePort);

    // For a DROP, capture the WFP runtime filter id that dropped it so `drain`
    // can attribute the drop to NetRuleRouter vs a foreign filter. The
    // `classifyDrop` arm of the event union is active only for a
    // CLASSIFY_DROP event; null-guard before deref.
    let drop_filter_id = if ev.r#type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        // SAFETY: for a CLASSIFY_DROP the union's `classifyDrop` pointer is the
        // active member and points to a valid FWPM_NET_EVENT_CLASSIFY_DROP2 for
        // the callback's duration.
        let drop_ptr = ev.Anonymous.classifyDrop;
        if drop_ptr.is_null() {
            None
        } else {
            Some((*drop_ptr).filterId)
        }
    } else {
        None
    };

    let observed_unix_ms = filetime_to_unix_ms(&h.timeStamp);
    let (process_path, user_sid) = if tcp_permit {
        tcp_connect_identity(ev, context, observed_unix_ms)
            .map_or((None, None), |(path, sid)| (Some(path), Some(sid)))
    } else {
        (decode_app_id(&h.appId), decode_sid(h.userId))
    };

    let obs = ConnectionObservation {
        pid: 0, // WFP net events identify by image path, not PID.
        process_path,
        user_sid,
        protocol,
        local,
        remote,
        verdict,
        drop_filter_id,
        blocked_by_nrr: None, // resolved in `drain` (off the WFP callback thread).
        nrr_drop_spec_id: None, // resolved in `drain` (off the WFP callback thread).
        observed_unix_ms,
        // A classify event is the connection itself; WFP reports no later fate.
        progress: ConnectionProgress::Attempt,
    };

    if let Ok(mut g) = context.buffer.lock() {
        if g.len() < BUFFER_CAP {
            g.push(obs);
        }
    }
}

/// Read the identity carried by the initial outbound TCP authorization.
/// Permits from a later layer and reauthorization are still diagnostics.
unsafe fn tcp_connect_identity(
    event: &FWPM_NET_EVENT2,
    context: &CallbackContext,
    observed_unix_ms: Option<u64>,
) -> Option<(String, String)> {
    let h = &event.header;
    observed_unix_ms?;
    if h.flags & TCP_IDENTITY_FIELDS != TCP_IDENTITY_FIELDS
        || h.flags & FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET != 0
        || h.localPort == 0
        || h.remotePort == 0
    {
        return None;
    }
    let layer = if h.ipVersion == FWP_IP_VERSION_V4 {
        context.connect_v4
    } else if h.ipVersion == FWP_IP_VERSION_V6 && h.scopeId == 0 {
        context.connect_v6
    } else {
        None
    }?;
    // SAFETY: the caller has checked that this is CLASSIFY_ALLOW.
    let allow = event.Anonymous.classifyAllow.as_ref()?;
    let outbound = allow.msFwpDirection == FWP_DIRECTION_OUTBOUND.0 as u32
        || allow.msFwpDirection == FWP_NET_EVENT_DIRECTION_OUT;
    if allow.layerId != layer
        || !outbound
        || allow.reauthReason != 0
        || h.appId.size > 65_536
        || h.appId.size & 1 != 0
    {
        return None;
    }
    Some((decode_app_id(&h.appId)?, decode_sid(h.userId)?))
}

/// The verdict a net event of type `kind` carries, or `None` when it is not a
/// connection classify.
///
/// Every other type (IKE/IPsec failures, capability and MAC drops, LPM) must
/// be dropped, never forwarded as `Unknown`: an `Unknown` attempt is how the
/// ETW backend says "the stack established this", so a UWP capability drop
/// would read as a healthy connection over the main link.
fn classify_verdict(kind: FWPM_NET_EVENT_TYPE) -> Option<ConnectionVerdict> {
    match kind {
        FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => Some(ConnectionVerdict::Permit),
        FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => Some(ConnectionVerdict::Block),
        _ => None,
    }
}

/// The one event type the subscription can ask the kernel for, or `None` to
/// subscribe unfiltered. Template conditions are AND'ed, so "drops or allows"
/// has no single-condition form; with allows on they dominate the stream and
/// the callback's own filter is enough.
fn subscription_event_type(scope: NetEventScope) -> Option<FWPM_NET_EVENT_TYPE> {
    match scope {
        NetEventScope::DropsOnly => Some(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP),
        NetEventScope::DropsAndAllows => None,
    }
}

fn event_type_condition(kind: FWPM_NET_EVENT_TYPE) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_NET_EVENT_TYPE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: kind.0 as u32,
            },
        },
    }
}

/// Decode a WFP `appId` byte blob (a UTF-16LE NT device path) into a `String`.
/// Returns `None` for an empty/absent blob.
///
/// # Safety
/// `blob.data` must point to `blob.size` valid bytes (or be null).
unsafe fn decode_app_id(
    blob: &windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB,
) -> Option<String> {
    if blob.data.is_null() || blob.size < 2 {
        return None;
    }
    let units = blob.size as usize / 2;
    let p = blob.data as *const u16;
    let slice = std::slice::from_raw_parts(p, units);
    // Trim a single trailing NUL if present.
    let end = slice.iter().position(|&u| u == 0).unwrap_or(units);
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&slice[..end]))
}

/// Convert a WFP net-event `userId` (a `*mut SID`) to its string form
/// (`S-1-5-…`). Returns `None` for a null SID or on conversion failure.
///
/// # Safety
/// `sid_ptr` must be null or point to a valid `SID` for the call's duration
/// (it is — the pointer is live for the callback invocation).
unsafe fn decode_sid(sid_ptr: *mut windows::Win32::Security::SID) -> Option<String> {
    if sid_ptr.is_null() {
        return None;
    }
    let mut out = PWSTR::null();
    if ConvertSidToStringSidW(PSID(sid_ptr as *mut std::ffi::c_void), &mut out).is_err()
        || out.is_null()
    {
        return None;
    }
    let s = out.to_string().ok();
    // ConvertSidToStringSidW allocates with LocalAlloc; release with LocalFree.
    let _ = LocalFree(HLOCAL(out.0 as *mut std::ffi::c_void));
    s
}

/// Convert a Win32 `FILETIME` (100 ns ticks since 1601-01-01) to Unix
/// milliseconds. Returns `None` for pre-epoch / zero stamps.
fn filetime_to_unix_ms(ft: &windows::Win32::Foundation::FILETIME) -> Option<u64> {
    const EPOCH_DELTA_100NS: u64 = 116_444_736_000_000_000; // 1601→1970 in 100ns
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    ticks
        .checked_sub(EPOCH_DELTA_100NS)
        .map(|since_epoch_100ns| since_epoch_100ns / 10_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_converts_to_unix_ms() {
        // 2026-06-26T03:44:50.400Z ≈ 1_782_445_490_400 ms.
        // FILETIME ticks = (unix_ms * 10_000) + EPOCH_DELTA.
        let unix_ms: u64 = 1_782_445_490_400;
        let ticks = unix_ms * 10_000 + 116_444_736_000_000_000;
        let ft = windows::Win32::Foundation::FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        assert_eq!(filetime_to_unix_ms(&ft), Some(unix_ms));
    }

    #[test]
    fn zero_filetime_is_none() {
        let ft = windows::Win32::Foundation::FILETIME::default();
        assert_eq!(filetime_to_unix_ms(&ft), None);
    }

    /// Collection found already on with nothing recorded is another product's
    /// setting: our note always lands before our change.
    #[test]
    fn collection_found_already_on_without_a_note_is_left_alone() {
        let (write, changed) = planned_change(Some(1), 1);
        assert!(!write);
        assert_eq!(restore_target(None, changed, None), (None, None));
    }

    #[test]
    fn an_option_we_switch_on_goes_back_to_what_it_held() {
        assert_eq!(planned_change(Some(0), 1), (true, Some(0)));
        // Unreadable: written, but there is no known value to put back.
        assert_eq!(planned_change(None, 1), (true, None));
    }

    /// Per option: an earlier instance that ran drops-only recorded no
    /// keywords, so this instance's own keyword change still goes back.
    #[test]
    fn a_note_outranks_per_option_not_wholesale() {
        let note = Some((Some(0), None));
        assert_eq!(restore_target(note, None, Some(0)), (Some(0), Some(0)));
    }

    /// A note from an instance that never got to run its own restore outranks
    /// what this one reads now.
    #[test]
    fn a_note_from_an_earlier_instance_outranks_what_we_read() {
        let note = Some((Some(0), Some(0)));
        assert_eq!(restore_target(note, None, None), (Some(0), Some(0)));
    }

    #[test]
    fn only_classify_events_become_observations() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW, FWPM_NET_EVENT_TYPE_CAPABILITY_DROP,
            FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC, FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE,
            FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE, FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE,
            FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP, FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP,
            FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL,
        };
        assert_eq!(
            classify_verdict(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP),
            Some(ConnectionVerdict::Block)
        );
        assert_eq!(
            classify_verdict(FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW),
            Some(ConnectionVerdict::Permit)
        );
        for foreign in [
            FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE,
            FWPM_NET_EVENT_TYPE_IKEEXT_QM_FAILURE,
            FWPM_NET_EVENT_TYPE_IKEEXT_EM_FAILURE,
            FWPM_NET_EVENT_TYPE_IPSEC_KERNEL_DROP,
            FWPM_NET_EVENT_TYPE_IPSEC_DOSP_DROP,
            FWPM_NET_EVENT_TYPE_CAPABILITY_DROP,
            FWPM_NET_EVENT_TYPE_CAPABILITY_ALLOW,
            FWPM_NET_EVENT_TYPE_CLASSIFY_DROP_MAC,
            FWPM_NET_EVENT_TYPE_LPM_PACKET_ARRIVAL,
            FWPM_NET_EVENT_TYPE(42),
        ] {
            assert_eq!(classify_verdict(foreign), None, "type {}", foreign.0);
        }
    }

    #[test]
    fn drops_only_asks_the_kernel_for_classify_drops_alone() {
        let kind = subscription_event_type(NetEventScope::DropsOnly);
        assert_eq!(kind, Some(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP));
        let c = event_type_condition(FWPM_NET_EVENT_TYPE_CLASSIFY_DROP);
        assert_eq!(c.fieldKey, FWPM_CONDITION_NET_EVENT_TYPE);
        assert_eq!(c.matchType, FWP_MATCH_EQUAL);
        assert_eq!(c.conditionValue.r#type, FWP_UINT32);
        // SAFETY: the value was built as UINT32 just above.
        assert_eq!(unsafe { c.conditionValue.Anonymous.uint32 }, 3);
    }

    /// AND'ed conditions cannot say "drop or allow"; a second condition
    /// would silently deliver nothing.
    #[test]
    fn drops_and_allows_subscribes_unfiltered() {
        assert_eq!(subscription_event_type(NetEventScope::DropsAndAllows), None);
    }

    #[test]
    fn what_we_actually_changed_is_what_goes_back() {
        assert_eq!(restore_target(None, Some(0), Some(7)), (Some(0), Some(7)));
    }

    /// The reset script hands the options back without the binary; its note
    /// name, option ids and written values must be these.
    #[test]
    fn the_reset_script_restores_the_same_options() {
        let lib = include_str!("../../../../../scripts/lib/service-paths.ps1");
        for line in [
            format!("$NrrWfpOptionsNote = '{PRIOR_OPTIONS_FILE}'"),
            "$NrrWfpCollectWritten = 1".to_string(),
            format!("$NrrWfpKeywordsWritten = {FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW}"),
            format!(
                "    const uint CollectNetEvents = {};",
                FWPM_ENGINE_COLLECT_NET_EVENTS.0
            ),
            format!(
                "    const uint MatchAnyKeywords = {};",
                FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS.0
            ),
            format!("    const uint Uint32Type = {};", FWP_UINT32.0),
        ] {
            assert!(lib.lines().any(|l| l == line), "{line}");
        }
    }
}

#[cfg(test)]
mod short_tcp_identity {
    use super::*;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWPM_NET_EVENT_CLASSIFY_ALLOW0, FWPM_NET_EVENT_FLAG_APP_ID_SET,
        FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET, FWPM_NET_EVENT_FLAG_IP_VERSION_SET,
        FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET, FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET,
        FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET, FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET,
        FWPM_NET_EVENT_FLAG_USER_ID_SET, FWP_BYTE_ARRAY16, FWP_BYTE_BLOB, FWP_DIRECTION_INBOUND,
        FWP_DIRECTION_OUTBOUND,
    };
    use windows::Win32::Security::{SID, SID_IDENTIFIER_AUTHORITY};

    // SDK fwpmtypes.h; older windows bindings may omit the flag.
    const FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET: u32 = 0x0000_0200;

    const REQUIRED: u32 = FWPM_NET_EVENT_FLAG_IP_VERSION_SET
        | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET
        | FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
        | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
        | FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET
        | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET
        | FWPM_NET_EVENT_FLAG_APP_ID_SET
        | FWPM_NET_EVENT_FLAG_USER_ID_SET;
    const APP: &str = r"\device\harddiskvolume2\apps\owner-probe.exe";
    const USER: &str = "S-1-5-21";
    // Invented fixture layer IDs. A live probe must resolve ALE layer GUIDs via BFE.
    const CONNECT_V4: u16 = 121;
    const CONNECT_V6: u16 = 122;

    fn case(
        ipv6: bool,
        edit: impl FnOnce(&mut FWPM_NET_EVENT2, &mut FWPM_NET_EVENT_CLASSIFY_ALLOW0),
    ) -> Option<(String, String)> {
        let (local, remote): (SocketAddr, SocketAddr) = if ipv6 {
            (
                "[::1]:45001".parse().expect("local"),
                "[::1]:45002".parse().expect("peer"),
            )
        } else {
            (
                "127.0.0.1:45001".parse().expect("local"),
                "127.0.0.1:45002".parse().expect("peer"),
            )
        };
        let mut path: Vec<u16> = APP.encode_utf16().chain([0]).collect();
        let mut sid = SID {
            Revision: 1,
            SubAuthorityCount: 1,
            IdentifierAuthority: SID_IDENTIFIER_AUTHORITY {
                Value: [0, 0, 0, 0, 0, 5],
            },
            SubAuthority: [21],
        };
        let mut allow = FWPM_NET_EVENT_CLASSIFY_ALLOW0 {
            layerId: if ipv6 { CONNECT_V6 } else { CONNECT_V4 },
            msFwpDirection: FWP_DIRECTION_OUTBOUND.0 as u32,
            ..Default::default()
        };
        let mut event = FWPM_NET_EVENT2 {
            r#type: FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW,
            ..Default::default()
        };
        event.Anonymous.classifyAllow = &mut allow;
        let header = &mut event.header;
        header.flags = REQUIRED;
        header.ipProtocol = IPPROTO_TCP;
        header.localPort = local.port();
        header.remotePort = remote.port();
        header.timeStamp.dwHighDateTime = (116_444_736_050_000_000u64 >> 32) as u32;
        header.timeStamp.dwLowDateTime = 116_444_736_050_000_000u64 as u32;
        header.appId = FWP_BYTE_BLOB {
            size: (path.len() * 2) as u32,
            data: path.as_mut_ptr().cast(),
        };
        header.userId = &mut sid;
        match (local, remote) {
            (SocketAddr::V4(local), SocketAddr::V4(remote)) => {
                header.ipVersion = FWP_IP_VERSION_V4;
                header.Anonymous1.localAddrV4 = u32::from(*local.ip());
                header.Anonymous2.remoteAddrV4 = u32::from(*remote.ip());
            }
            (SocketAddr::V6(local), SocketAddr::V6(remote)) => {
                header.ipVersion = FWP_IP_VERSION_V6;
                header.Anonymous1.localAddrV6 = FWP_BYTE_ARRAY16 {
                    byteArray16: local.ip().octets(),
                };
                header.Anonymous2.remoteAddrV6 = FWP_BYTE_ARRAY16 {
                    byteArray16: remote.ip().octets(),
                };
            }
            _ => unreachable!("fixture families agree"),
        }
        edit(&mut event, &mut allow);
        let context = CallbackContext {
            buffer: Arc::default(),
            connect_v4: Some(CONNECT_V4),
            connect_v6: Some(CONNECT_V6),
        };
        // SAFETY: the callback borrows the buffer and the live fixture data.
        unsafe { handle_net_event(std::ptr::from_ref(&context).cast_mut().cast(), &event) };
        let mut observations = context.buffer.lock().expect("unpoisoned buffer");
        let observation = observations.pop()?;
        assert_eq!(observation.verdict, ConnectionVerdict::Permit);
        assert_eq!(
            observation.process_path.is_some(),
            observation.user_sid.is_some()
        );
        observation.process_path.zip(observation.user_sid)
    }

    #[test]
    fn short_tcp_keeps_appid_and_sid_as_a_pair_for_both_ip_families() {
        for ipv6 in [false, true] {
            assert_eq!(case(ipv6, |_, _| {}), Some((APP.into(), USER.into())));
        }
    }

    #[test]
    fn subscribe4_keeps_short_tcp_identity_from_the_native_event5_layout() {
        for ipv6 in [false, true] {
            let _ = case(ipv6, |source, allow| {
                let old = &source.header;
                let mut event = FWPM_NET_EVENT5 {
                    r#type: FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW,
                    ..Default::default()
                };
                event.header.flags = old.flags;
                event.header.ipVersion = old.ipVersion;
                event.header.ipProtocol = old.ipProtocol;
                event.header.localPort = old.localPort;
                event.header.remotePort = old.remotePort;
                event.header.timeStamp = old.timeStamp;
                event.header.appId = old.appId;
                event.header.userId = old.userId;
                // SAFETY: the fixture initializes the address arm for its family.
                unsafe {
                    if ipv6 {
                        event.header.Anonymous1.localAddrV6 = old.Anonymous1.localAddrV6;
                        event.header.Anonymous2.remoteAddrV6 = old.Anonymous2.remoteAddrV6;
                    } else {
                        event.header.Anonymous1.localAddrV4 = old.Anonymous1.localAddrV4;
                        event.header.Anonymous2.remoteAddrV4 = old.Anonymous2.remoteAddrV4;
                    }
                }
                let mut native_allow = *allow;
                // Value observed at the Subscribe4 callback on Windows 11.
                native_allow.msFwpDirection = 0x3901;
                event.Anonymous.classifyAllow = &mut native_allow;
                let context = CallbackContext {
                    buffer: Arc::default(),
                    connect_v4: Some(CONNECT_V4),
                    connect_v6: Some(CONNECT_V6),
                };
                // SAFETY: context, event, and both identity buffers outlive the call.
                unsafe {
                    net_event_callback4(std::ptr::from_ref(&context).cast_mut().cast(), &event)
                };
                let observations = context.buffer.lock().expect("unpoisoned buffer");
                assert_eq!(observations.len(), 1);
                let observation = &observations[0];
                assert_eq!(observation.verdict, ConnectionVerdict::Permit);
                assert_eq!(observation.process_path.as_deref(), Some(APP));
                assert_eq!(observation.user_sid.as_deref(), Some(USER));
                assert_eq!(observation.local.port(), 45001);
                assert_eq!(observation.remote.port(), 45002);
                assert_eq!(observation.local.is_ipv6(), ipv6);
                assert_eq!(observation.observed_unix_ms, Some(5000));
            });
        }
    }

    #[test]
    fn subscribe4_reports_the_blocking_filter_id() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_NET_EVENT_CLASSIFY_DROP2;

        let context = CallbackContext {
            buffer: Arc::default(),
            connect_v4: None,
            connect_v6: None,
        };
        let mut drop = FWPM_NET_EVENT_CLASSIFY_DROP2 {
            filterId: 17,
            ..Default::default()
        };
        let mut event = FWPM_NET_EVENT5 {
            r#type: FWPM_NET_EVENT_TYPE_CLASSIFY_DROP,
            ..Default::default()
        };
        event.header.ipVersion = FWP_IP_VERSION_V4;
        event.header.ipProtocol = IPPROTO_UDP;
        event.header.Anonymous1.localAddrV4 = u32::from(Ipv4Addr::LOCALHOST);
        event.header.Anonymous2.remoteAddrV4 = u32::from(Ipv4Addr::LOCALHOST);
        event.Anonymous.classifyDrop = &mut drop;
        // SAFETY: context and its event payload outlive the call.
        unsafe { net_event_callback4(std::ptr::from_ref(&context).cast_mut().cast(), &event) };
        let observations = context.buffer.lock().expect("unpoisoned buffer");
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].verdict, ConnectionVerdict::Block);
        assert_eq!(observations[0].drop_filter_id, Some(17));
    }

    #[test]
    fn short_tcp_without_identity_presence_is_not_attributed() {
        for ipv6 in [false, true] {
            for missing in [
                FWPM_NET_EVENT_FLAG_APP_ID_SET,
                FWPM_NET_EVENT_FLAG_USER_ID_SET,
            ] {
                assert_eq!(case(ipv6, |e, _| e.header.flags &= !missing), None);
            }
        }
    }

    #[test]
    fn short_tcp_from_another_layer_direction_or_reauth_is_not_attributed() {
        assert_eq!(case(false, |_, a| a.layerId = CONNECT_V6), None);
        assert_eq!(case(true, |_, a| a.layerId = CONNECT_V4), None);
        assert_eq!(
            case(false, |_, a| a.msFwpDirection =
                FWP_DIRECTION_INBOUND.0 as u32),
            None
        );
        for direction in [0x3900, 0x3902, 0x3903] {
            assert_eq!(case(false, |_, a| a.msFwpDirection = direction), None);
        }
        assert_eq!(case(false, |_, a| a.reauthReason = 1), None);
        assert_eq!(
            case(true, |e, _| e.header.flags |=
                FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET),
            None
        );
    }
}
