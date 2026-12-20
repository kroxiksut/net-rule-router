//! OS network-topology change observer — the Windows mechanism backend.
//!
//! The neutral [`NetworkChangeObserver`] port + `NoopNetworkChangeObserver` live
//! in `nrr-platform-api`; this module holds only the Windows implementation
//! ([`WindowsNetworkChangeObserver`], via `NotifyIpInterfaceChange` +
//! `NotifyRouteChange2`). The port + its types are re-exported below so existing
//! `nrr_platform_windows::network_change::*` paths keep resolving unchanged.
//!
//! The callback runs on a Win32 worker thread and does the MINIMUM (it pokes a
//! debounced trigger owned by the caller); coalescing lives in the neutral layer.

#![allow(unsafe_code)]

// The neutral port + OS-agnostic no-op live in `nrr-platform-api`.
// Re-export them so consumers (`service-runtime`) keep importing from here.
pub use nrr_platform_api::network_change::{
    NetworkChangeCallback, NetworkChangeObserver, NetworkChangeSubscription,
    NoopNetworkChangeObserver,
};

// ── Windows impl (NotifyIpInterfaceChange + NotifyRouteChange2) ────────────────

#[cfg(target_os = "windows")]
use std::ffi::c_void;

#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{HANDLE, NO_ERROR};
#[cfg(target_os = "windows")]
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MibAddInstance, MibDeleteInstance, NotifyIpInterfaceChange,
    NotifyRouteChange2, NotifyUnicastIpAddressChange, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
#[cfg(target_os = "windows")]
use windows::Win32::Networking::WinSock::AF_UNSPEC;

#[cfg(target_os = "windows")]
use crate::error::PlatformError;

/// Heap context handed to the OS as the callback's caller-context. Kept alive by
/// the subscription guard and freed ONLY after both notifications are cancelled
/// (see [`WindowsSubscriptionGuard::drop`]), so no in-flight callback can ever
/// dereference a freed pointer.
#[cfg(target_os = "windows")]
struct ObserverContext {
    on_change: NetworkChangeCallback,
    /// Route notices of our own noted writes are not reported.
    skip_own_routes: bool,
}

/// Common body for both change callbacks: read the context and poke the caller.
///
/// # Safety
/// `context` must be the live `*mut ObserverContext` passed to the `Notify*`
/// call (non-null, still alive because the notification has not been cancelled).
#[cfg(target_os = "windows")]
unsafe fn fire(
    context: *const c_void,
    source: &'static str,
    notification_type: MIB_NOTIFICATION_TYPE,
    interface: Option<(u32, u16)>,
) {
    if context.is_null() {
        return;
    }
    // SAFETY: per the contract above, `context` points at the live
    // `ObserverContext` we registered; it outlives every callback because it is
    // freed only after `CancelMibChangeNotify2` makes callbacks quiescent.
    let ctx = &*(context as *const ObserverContext);
    // A panic must NEVER unwind across the `extern "system"` FFI boundary (UB).
    // The poke only locks + notifies, but guard defensively.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx.skip_own_routes {
            if let Some((ifindex, family)) = interface {
                tracing::info!(
                    target: "nrr::network-change",
                    msg_key = "network-change-notification",
                    reason = source,
                    event_type = notification_type.0,
                    ifindex,
                    family,
                    "Foreign network-change notification received",
                );
            } else {
                tracing::info!(
                    target: "nrr::network-change",
                    msg_key = "network-change-notification",
                    reason = source,
                    event_type = notification_type.0,
                    "Foreign network-change notification received",
                );
            }
        }
        (ctx.on_change)();
    }));
}

/// `NotifyIpInterfaceChange` callback. Only the identity fields of the partial
/// OS row are diagnostic evidence; all notifications still trigger re-evaluation.
#[cfg(target_os = "windows")]
unsafe extern "system" fn interface_change_callback(
    caller_context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    let interface = if row.is_null() {
        None
    } else {
        // SAFETY: Windows provides these identity fields for this callback's duration.
        Some(((*row).InterfaceIndex, (*row).Family.0))
    };
    fire(caller_context, "interface", notification_type, interface);
}

/// `NotifyRouteChange2` callback. Catches a secondary adapter silently changing/withdrawing
/// its default route without a link-state transition.
#[cfg(target_os = "windows")]
unsafe extern "system" fn route_change_callback(
    caller_context: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() {
        return;
    }
    // SAFETY: as in `fire`: the context outlives every callback.
    let ctx = &*(caller_context as *const ObserverContext);
    if ctx.skip_own_routes && !row.is_null() {
        let removed = if notification_type == MibAddInstance {
            Some(false)
        } else if notification_type == MibDeleteInstance {
            Some(true)
        } else {
            None
        };
        // SAFETY: a non-null row is valid for the duration of the callback.
        let row = &*row;
        let echo = removed.is_some_and(|removed| {
            crate::win32_ffi::route_table::is_own_echo(
                row,
                removed,
                nrr_platform_api::own_route_writes::process_route_writes(),
                std::time::Instant::now(),
            )
        });
        if echo {
            return;
        }
    }
    fire(caller_context, "route", notification_type, None);
}

/// `NotifyUnicastIpAddressChange` callback: an address added or removed moves
/// the adapter table without any interface property changing.
#[cfg(target_os = "windows")]
unsafe extern "system" fn address_change_callback(
    caller_context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    fire(caller_context, "address", notification_type, None);
}

/// Drop guard for a live Windows subscription. Cancels BOTH notifications, then
/// frees the context — order is load-bearing (free-before-cancel is a
/// use-after-free, since `CancelMibChangeNotify2` is what guarantees no callback
/// is still running).
#[cfg(target_os = "windows")]
struct WindowsSubscriptionGuard {
    interface_handle: HANDLE,
    route_handle: HANDLE,
    address_handle: HANDLE,
    context: *mut ObserverContext,
}

// SAFETY: the raw fields are only touched on `Drop` (single-threaded teardown).
// `CancelMibChangeNotify2` blocks until in-flight callbacks return, after which
// the context is exclusively owned here and safe to free. The callbacks
// themselves only read through the pointer.
#[cfg(target_os = "windows")]
unsafe impl Send for WindowsSubscriptionGuard {}
#[cfg(target_os = "windows")]
unsafe impl Sync for WindowsSubscriptionGuard {}

#[cfg(target_os = "windows")]
impl Drop for WindowsSubscriptionGuard {
    fn drop(&mut self) {
        // SAFETY: cancel both notifications first; each `CancelMibChangeNotify2`
        // blocks until any running callback for that handle has returned, so
        // afterwards no callback can dereference `context`. THEN reclaim the Box.
        unsafe {
            if !self.interface_handle.is_invalid() {
                let _ = CancelMibChangeNotify2(self.interface_handle);
            }
            if !self.route_handle.is_invalid() {
                let _ = CancelMibChangeNotify2(self.route_handle);
            }
            if !self.address_handle.is_invalid() {
                let _ = CancelMibChangeNotify2(self.address_handle);
            }
            if !self.context.is_null() {
                drop(Box::from_raw(self.context));
            }
        }
    }
}

/// Production observer: registers `NotifyIpInterfaceChange` (link up/down, IP
/// add/remove) and `NotifyRouteChange2` (default-route add/remove) so a secondary adapter
/// coming up or dropping re-drives routing within ~debounce, not ~1–30 s.
#[cfg(target_os = "windows")]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsNetworkChangeObserver;

#[cfg(target_os = "windows")]
impl NetworkChangeObserver for WindowsNetworkChangeObserver {
    fn subscribe(
        &self,
        on_change: NetworkChangeCallback,
    ) -> Result<NetworkChangeSubscription, PlatformError> {
        subscribe_with(on_change, false)
    }

    fn subscribe_foreign(
        &self,
        on_change: NetworkChangeCallback,
    ) -> Result<NetworkChangeSubscription, PlatformError> {
        static FOREIGN: std::sync::OnceLock<
            nrr_platform_api::network_change::SharedNetworkChangeFeed,
        > = std::sync::OnceLock::new();
        FOREIGN
            .get_or_init(Default::default)
            .subscribe(on_change, |callback| subscribe_with(callback, true))
    }
}

#[cfg(target_os = "windows")]
fn subscribe_with(
    on_change: NetworkChangeCallback,
    skip_own_routes: bool,
) -> Result<NetworkChangeSubscription, PlatformError> {
    // Leak the context to a raw pointer; ownership moves into the guard,
    // which frees it on drop (after cancelling the notifications).
    let context = Box::into_raw(Box::new(ObserverContext {
        on_change,
        skip_own_routes,
    }));
    let mut interface_handle = HANDLE::default();
    let mut route_handle = HANDLE::default();
    let mut address_handle = HANDLE::default();

    // SAFETY: `context` is a live, non-null Box pointer kept alive in the
    // returned guard until after cancellation; `interface_change_callback`
    // is a valid `extern "system"` fn matching the expected signature;
    // `&mut interface_handle` is a valid out-pointer on this frame.
    // `false` = no synchronous initial notification.
    let iface_status = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(interface_change_callback),
            Some(context as *const c_void),
            false,
            &mut interface_handle,
        )
    };
    if iface_status != NO_ERROR {
        // SAFETY: no notification was registered against `context`, so it is
        // exclusively owned here; reclaim it.
        unsafe { drop(Box::from_raw(context)) };
        return Err(PlatformError::Win32 {
            operation: "NotifyIpInterfaceChange",
            code: iface_status.0,
            message: format!("NotifyIpInterfaceChange → Win32 error {}", iface_status.0),
        });
    }

    // SAFETY: same context/callback/out-pointer validity as above.
    let route_status = unsafe {
        NotifyRouteChange2(
            AF_UNSPEC,
            Some(route_change_callback),
            context as *const c_void,
            false,
            &mut route_handle,
        )
    };
    if route_status != NO_ERROR {
        // SAFETY: the interface notification IS live against `context`;
        // cancel it first (quiesces callbacks) THEN free the context.
        unsafe {
            let _ = CancelMibChangeNotify2(interface_handle);
            drop(Box::from_raw(context));
        }
        return Err(PlatformError::Win32 {
            operation: "NotifyRouteChange2",
            code: route_status.0,
            message: format!("NotifyRouteChange2 → Win32 error {}", route_status.0),
        });
    }

    // SAFETY: same context/callback/out-pointer validity as above.
    let address_status = unsafe {
        NotifyUnicastIpAddressChange(
            AF_UNSPEC,
            Some(address_change_callback),
            Some(context as *const c_void),
            false,
            &mut address_handle,
        )
    };
    if address_status != NO_ERROR {
        // SAFETY: both earlier notifications are live against `context`;
        // cancel them (quiescing callbacks) THEN free the context.
        unsafe {
            let _ = CancelMibChangeNotify2(interface_handle);
            let _ = CancelMibChangeNotify2(route_handle);
            drop(Box::from_raw(context));
        }
        return Err(PlatformError::Win32 {
            operation: "NotifyUnicastIpAddressChange",
            code: address_status.0,
            message: format!(
                "NotifyUnicastIpAddressChange → Win32 error {}",
                address_status.0
            ),
        });
    }

    Ok(NetworkChangeSubscription::new(Box::new(
        WindowsSubscriptionGuard {
            interface_handle,
            route_handle,
            address_handle,
            context,
        },
    )))
}
