#[cfg(any(windows, target_os = "linux"))]
pub use nrr_ipc_client::ctl_probe::DnsObservationError;
use nrr_platform_api::service_control::{ServiceControlError, ServiceStatusReport};
use nrr_shared::ipc_payloads::CtlSecurityAlertsResponse;
use nrr_shared::ipc_payloads::CtlSecuritySummaryResponse;
use nrr_shared::ipc_payloads::{
    CtlConnectionPreviewRequest, CtlConnectionPreviewResponse, CtlConnectionProposeRequest,
    CtlConnectionProposeResponse, CtlDiagnosticEventsRequest, CtlDiagnosticEventsResponse,
    CtlRulesPreviewRequest, CtlRulesPreviewResponse, CtlSnapshotInterfacesResponse,
    DnsObservationGetResponse, RulesListResponse,
};
use nrr_shared::ipc_payloads::{CtlSecurityAckPreview, CtlSecurityAckRequest};

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum InterfacesError {
    PeerIdentityUnsupported,
}

#[cfg(not(any(windows, target_os = "linux")))]
pub enum DnsObservationError {
    Unavailable,
    Busy,
    Denied,
    Timeout,
    Invalidated,
}

#[cfg(windows)]
pub fn preview_security_ack(
    request: CtlSecurityAckRequest,
) -> Result<CtlSecurityAckPreview, &'static str> {
    nrr_ipc_client::ctl_probe::preview_security_ack(request)
}

#[cfg(windows)]
pub fn confirm_security_ack(token: &str) -> Result<(), &'static str> {
    nrr_ipc_client::ctl_probe::confirm_security_ack(token)
}

#[cfg(target_os = "linux")]
pub fn preview_security_ack(
    request: CtlSecurityAckRequest,
) -> Result<CtlSecurityAckPreview, &'static str> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| "preview-unavailable")?
        .into_parts();
    nrr_ipc_client::ctl_probe::preview_security_ack_verified(
        stream,
        deadline,
        || lease.is_alive(),
        request,
    )
}

#[cfg(target_os = "linux")]
pub fn confirm_security_ack(token: &str) -> Result<(), &'static str> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| "confirmation-unavailable")?
        .into_parts();
    nrr_ipc_client::ctl_probe::confirm_security_ack_verified(
        stream,
        deadline,
        || lease.is_alive(),
        token,
    )
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn preview_security_ack(
    _request: CtlSecurityAckRequest,
) -> Result<CtlSecurityAckPreview, &'static str> {
    Err("preview-unavailable")
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn confirm_security_ack(_token: &str) -> Result<(), &'static str> {
    Err("confirmation-unavailable")
}

#[cfg(windows)]
static DLL_SEARCH_RESTRICTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

#[cfg(windows)]
pub fn restrict_dll_search() {
    DLL_SEARCH_RESTRICTED
        .get_or_init(|| nrr_platform_windows::dll_search::restrict_dll_search().is_ok());
}

#[cfg(not(windows))]
pub fn restrict_dll_search() {}

#[cfg(windows)]
pub fn initialize() -> bool {
    DLL_SEARCH_RESTRICTED.get().copied().unwrap_or(false)
}

#[cfg(not(windows))]
pub fn initialize() -> bool {
    true
}

#[cfg(windows)]
pub fn query_status() -> Result<Option<ServiceStatusReport>, ServiceControlError> {
    use nrr_platform_api::service_control::ServiceControlPort;
    nrr_platform_windows::service_control::WindowsServiceControl::new().query()
}

#[cfg(windows)]
pub fn read_interfaces() -> Result<Option<CtlSnapshotInterfacesResponse>, InterfacesError> {
    Ok(nrr_ipc_client::ctl_probe::read_interfaces())
}

#[cfg(windows)]
pub fn read_rules() -> Option<RulesListResponse> {
    nrr_ipc_client::ctl_probe::read_rules()
}

#[cfg(windows)]
pub fn read_security_summary() -> Result<CtlSecuritySummaryResponse, DnsObservationError> {
    nrr_ipc_client::ctl_probe::read_security_summary_detailed()
}

#[cfg(windows)]
pub fn read_security_alerts() -> Result<CtlSecurityAlertsResponse, DnsObservationError> {
    nrr_ipc_client::ctl_probe::read_security_alerts()
}

#[cfg(windows)]
pub fn read_diagnostic_events(
    request: CtlDiagnosticEventsRequest,
) -> Option<CtlDiagnosticEventsResponse> {
    nrr_ipc_client::ctl_probe::read_diagnostic_events(request)
}

#[cfg(windows)]
pub fn preview_connection(
    request: CtlConnectionPreviewRequest,
) -> Result<CtlConnectionPreviewResponse, &'static str> {
    nrr_ipc_client::ctl_probe::preview_connection(request)
}

#[cfg(windows)]
pub fn preview_rules(
    request: CtlRulesPreviewRequest,
) -> Result<CtlRulesPreviewResponse, &'static str> {
    nrr_ipc_client::ctl_probe::preview_rules(request)
}

#[cfg(windows)]
pub fn propose_connection(
    request: CtlConnectionProposeRequest,
) -> Result<CtlConnectionProposeResponse, &'static str> {
    nrr_ipc_client::ctl_probe::propose_connection(request)
}

#[cfg(windows)]
pub fn confirm_rules(token: &str) -> Result<(), &'static str> {
    nrr_ipc_client::ctl_probe::confirm_rules(token)
}

#[cfg(windows)]
pub fn confirm_connection(token: &str) -> Result<(), &'static str> {
    nrr_ipc_client::ctl_probe::confirm_connection(token)
}

#[cfg(windows)]
pub fn check_dns() -> Result<DnsObservationGetResponse, DnsObservationError> {
    nrr_ipc_client::ctl_probe::check_dns()
}

#[cfg(target_os = "linux")]
pub fn read_interfaces() -> Result<Option<CtlSnapshotInterfacesResponse>, InterfacesError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let peer = match nrr_platform_linux::browser_peer::connect_verified(deadline) {
        Ok(peer) => peer,
        Err(error) if nrr_platform_linux::browser_peer::is_peer_pidfd_unsupported(&error) => {
            return Err(InterfacesError::PeerIdentityUnsupported);
        }
        Err(_) => return Ok(None),
    };
    let (stream, lease) = peer.into_parts();
    Ok(nrr_ipc_client::ctl_probe::read_interfaces_verified(
        stream,
        deadline,
        || lease.is_alive(),
    ))
}

#[cfg(target_os = "linux")]
pub fn read_rules() -> Option<RulesListResponse> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .ok()?
        .into_parts();
    nrr_ipc_client::ctl_probe::read_rules_verified(stream, deadline, || lease.is_alive())
}

#[cfg(target_os = "linux")]
pub fn read_security_summary() -> Result<CtlSecuritySummaryResponse, DnsObservationError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| DnsObservationError::Unavailable)?
        .into_parts();
    nrr_ipc_client::ctl_probe::read_security_summary_verified_detailed(stream, deadline, || {
        lease.is_alive()
    })
}

#[cfg(target_os = "linux")]
pub fn read_security_alerts() -> Result<CtlSecurityAlertsResponse, DnsObservationError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| DnsObservationError::Unavailable)?
        .into_parts();
    nrr_ipc_client::ctl_probe::read_security_alerts_verified(stream, deadline, || lease.is_alive())
}

#[cfg(target_os = "linux")]
pub fn read_diagnostic_events(
    request: CtlDiagnosticEventsRequest,
) -> Option<CtlDiagnosticEventsResponse> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .ok()?
        .into_parts();
    nrr_ipc_client::ctl_probe::read_diagnostic_events_verified(
        stream,
        deadline,
        || lease.is_alive(),
        request,
    )
}

#[cfg(target_os = "linux")]
pub fn preview_connection(
    request: CtlConnectionPreviewRequest,
) -> Result<CtlConnectionPreviewResponse, &'static str> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| "preview-unavailable")?
        .into_parts();
    nrr_ipc_client::ctl_probe::preview_connection_verified(
        stream,
        deadline,
        || lease.is_alive(),
        request,
    )
}

#[cfg(target_os = "linux")]
pub fn check_dns() -> Result<DnsObservationGetResponse, DnsObservationError> {
    let deadline = std::time::Instant::now() + nrr_ipc_client::ctl_probe::DNS_OBSERVATION_TIMEOUT;
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| DnsObservationError::Unavailable)?
        .into_parts();
    nrr_ipc_client::ctl_probe::check_dns_verified(stream, deadline, || lease.is_alive())
}

#[cfg(target_os = "linux")]
pub fn preview_rules(
    request: CtlRulesPreviewRequest,
) -> Result<CtlRulesPreviewResponse, &'static str> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| "preview-unavailable")?
        .into_parts();
    nrr_ipc_client::ctl_probe::preview_rules_verified(
        stream,
        deadline,
        || lease.is_alive(),
        request,
    )
}

#[cfg(target_os = "linux")]
pub fn propose_connection(
    request: CtlConnectionProposeRequest,
) -> Result<CtlConnectionProposeResponse, &'static str> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| "preview-unavailable")?
        .into_parts();
    nrr_ipc_client::ctl_probe::propose_connection_verified(
        stream,
        deadline,
        || lease.is_alive(),
        request,
    )
}

#[cfg(target_os = "linux")]
pub fn confirm_rules(token: &str) -> Result<(), &'static str> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| "confirmation-unavailable")?
        .into_parts();
    nrr_ipc_client::ctl_probe::confirm_rules_verified(stream, deadline, || lease.is_alive(), token)
}

#[cfg(target_os = "linux")]
pub fn confirm_connection(token: &str) -> Result<(), &'static str> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
        .map_err(|_| "confirmation-unavailable")?
        .into_parts();
    nrr_ipc_client::ctl_probe::confirm_connection_verified(
        stream,
        deadline,
        || lease.is_alive(),
        token,
    )
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn read_interfaces() -> Result<Option<CtlSnapshotInterfacesResponse>, InterfacesError> {
    Ok(None)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn read_rules() -> Option<RulesListResponse> {
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn read_security_summary() -> Result<CtlSecuritySummaryResponse, DnsObservationError> {
    Err(DnsObservationError::Unavailable)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn read_security_alerts() -> Result<CtlSecurityAlertsResponse, DnsObservationError> {
    Err(DnsObservationError::Unavailable)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn read_diagnostic_events(
    _request: CtlDiagnosticEventsRequest,
) -> Option<CtlDiagnosticEventsResponse> {
    None
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn preview_connection(
    _request: CtlConnectionPreviewRequest,
) -> Result<CtlConnectionPreviewResponse, &'static str> {
    Err("preview-unavailable")
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn check_dns() -> Result<DnsObservationGetResponse, DnsObservationError> {
    Err(DnsObservationError::Unavailable)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn preview_rules(
    _request: CtlRulesPreviewRequest,
) -> Result<CtlRulesPreviewResponse, &'static str> {
    Err("preview-unavailable")
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn propose_connection(
    _request: CtlConnectionProposeRequest,
) -> Result<CtlConnectionProposeResponse, &'static str> {
    Err("preview-unavailable")
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn confirm_rules(_token: &str) -> Result<(), &'static str> {
    Err("confirmation-unavailable")
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn confirm_connection(_token: &str) -> Result<(), &'static str> {
    Err("confirmation-unavailable")
}

#[cfg(target_os = "linux")]
pub fn query_status() -> Result<Option<ServiceStatusReport>, ServiceControlError> {
    use nrr_platform_api::service_control::ServiceControlPort;
    use nrr_platform_linux::service_control::{LinuxServiceControl, PasswordPrompt};
    LinuxServiceControl::new(PasswordPrompt::Never).query()
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn query_status() -> Result<Option<ServiceStatusReport>, ServiceControlError> {
    Err(ServiceControlError::Unsupported {
        operation: "status",
    })
}
