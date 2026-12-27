//! Bounded enumeration of readable filters in the dedicated sublayer.
//! WFP omits filters the caller cannot read. This can reject visible extras
//! and cannot establish that no hidden filters exist.
//! See FwpmFilterCreateEnumHandle0, remarks on read access and transactions.

use super::{bound_batch, token_to_handle, unconfirmed, PlatformError, WfpEngineToken, GUID};
use std::ffi::c_void;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FWPM_FILTER0,
};

const PAGE_SIZE: u32 = 64;
const MAX_VISIBLE_FILTERS: usize = 65_536;
const ENUM_BUDGET: Duration = Duration::from_secs(3);

pub(super) fn visible_sublayer_keys(token: &WfpEngineToken) -> Result<Vec<GUID>, PlatformError> {
    let engine = token_to_handle(token);
    let mut handle = HANDLE::default();
    // SAFETY: the engine is live and the output slot is valid. A null
    // template enumerates all readable filters across layers and providers.
    let code = unsafe { FwpmFilterCreateEnumHandle0(engine, None, &mut handle) };
    if code != 0 {
        return Err(win32_error("FwpmFilterCreateEnumHandle0", code));
    }
    if handle.0.is_null() {
        return Err(unconfirmed("WFP returned no filter enumeration handle"));
    }
    let enumeration = Enumeration {
        engine,
        handle: Some(handle),
    };
    let result = collect_keys(engine, handle);
    let close = enumeration.close();
    let keys = result?;
    close?;
    Ok(keys)
}

fn collect_keys(engine: HANDLE, handle: HANDLE) -> Result<Vec<GUID>, PlatformError> {
    let started = Instant::now();
    let mut count = 0usize;
    let mut keys = Vec::new();
    loop {
        if started.elapsed() >= ENUM_BUDGET {
            return Err(unconfirmed(
                "WFP filter enumeration exceeded its time budget",
            ));
        }
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut returned = 0;
        // SAFETY: the enumeration is live and both output slots are valid.
        let code =
            unsafe { FwpmFilterEnum0(engine, handle, PAGE_SIZE, &mut entries, &mut returned) };
        let page = Page(entries.cast());
        if code != 0 {
            return Err(win32_error("FwpmFilterEnum0", code));
        }
        if started.elapsed() >= ENUM_BUDGET {
            return Err(unconfirmed(
                "WFP filter enumeration exceeded its time budget",
            ));
        }
        if returned > PAGE_SIZE || (returned != 0 && page.0.is_null()) {
            return Err(unconfirmed("invalid WFP filter enumeration page"));
        }
        count = count
            .checked_add(returned as usize)
            .filter(|&count| count <= MAX_VISIBLE_FILTERS)
            .ok_or_else(|| unconfirmed("WFP filter enumeration exceeded its bound"))?;
        if returned != 0 {
            // SAFETY: the successful call owns an array of returned pointers
            // until the page is freed. Each non-null row belongs to it.
            let rows = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            for &row in rows {
                // SAFETY: a non-null row belongs to the live page.
                let row = unsafe { row.as_ref() }
                    .ok_or_else(|| unconfirmed("WFP returned a null filter row"))?;
                if row.subLayerKey == bound_batch::SUBLAYER {
                    if keys.len() >= bound_batch::SLOT_COUNT {
                        return Err(unconfirmed("too many visible filters in guard sublayer"));
                    }
                    keys.push(row.filterKey);
                }
            }
        }
        drop(page);
        if returned < PAGE_SIZE {
            return Ok(keys);
        }
    }
}

fn win32_error(operation: &'static str, code: u32) -> PlatformError {
    PlatformError::Win32 {
        operation,
        code,
        message: format!("Win32 error 0x{code:08X}"),
    }
}

struct Enumeration {
    engine: HANDLE,
    handle: Option<HANDLE>,
}

impl Enumeration {
    fn close(mut self) -> Result<(), PlatformError> {
        if let Some(handle) = self.handle.take() {
            // SAFETY: this is the live handle created above, closed once.
            let code = unsafe { FwpmFilterDestroyEnumHandle0(self.engine, handle) };
            if code != 0 {
                return Err(win32_error("FwpmFilterDestroyEnumHandle0", code));
            }
        }
        Ok(())
    }
}

impl Drop for Enumeration {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            // SAFETY: this handle is still owned by the enumeration.
            let _ = unsafe { FwpmFilterDestroyEnumHandle0(self.engine, handle) };
        }
    }
}

struct Page(*mut c_void);

impl Drop for Page {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a non-null page was allocated by FwpmFilterEnum0.
            unsafe { FwpmFreeMemory0(&mut self.0) };
        }
    }
}
