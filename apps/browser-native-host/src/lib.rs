#[cfg(any(windows, target_os = "linux"))]
use nrr_platform_api::browser_service::BrowserDiagnosticsLauncher;
#[cfg(not(windows))]
use nrr_platform_api::browser_service::BrowserServiceProbe;
use nrr_platform_api::browser_service::BrowserServiceStatus;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::time::Duration;

const MAX_FRAME: usize = 16 * 1024;
const MAX_MESSAGES: usize = 64;

pub fn read_secondary_policy() -> Option<nrr_shared::ipc_payloads::BrowserPolicyGetResponse> {
    read_browser_policy(None)
}

fn read_browser_policy(
    hostname: Option<&str>,
) -> Option<nrr_shared::ipc_payloads::BrowserPolicyGetResponse> {
    #[cfg(windows)]
    {
        nrr_ipc_client::browser_probe::negotiate_and_read_browser_policy(hostname)
            .ok()?
            .1
    }
    #[cfg(target_os = "linux")]
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let (stream, lease) = nrr_platform_linux::browser_peer::connect_verified(deadline)
            .ok()?
            .into_parts();
        nrr_ipc_client::browser_probe_unix::read_browser_policy_verified(
            stream,
            deadline,
            || lease.is_alive(),
            hostname,
        )
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    None
}

#[cfg(not(windows))]
struct PlatformBrowserProbe;

#[cfg(not(windows))]
impl BrowserServiceProbe for PlatformBrowserProbe {
    fn negotiate(&self) -> BrowserServiceStatus {
        #[cfg(target_os = "linux")]
        {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            classify_probe(
                nrr_platform_linux::browser_peer::connect_verified(deadline).map(|peer| {
                    let (stream, lease) = peer.into_parts();
                    nrr_ipc_client::browser_probe_unix::negotiate_verified(stream, deadline, || {
                        lease.is_alive()
                    })
                }),
            )
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            BrowserServiceStatus::Unknown
        }
    }
}

#[cfg(any(test, windows, target_os = "linux"))]
fn classify_probe(result: io::Result<bool>) -> BrowserServiceStatus {
    match result {
        Ok(true) => BrowserServiceStatus::Negotiated,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            BrowserServiceStatus::Unavailable
        }
        _ => BrowserServiceStatus::Unknown,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(rename = "type")]
    kind: String,
    protocol: u32,
    #[serde(rename = "requestId")]
    request_id: String,
    #[serde(default)]
    hostname: Option<String>,
}

#[derive(Serialize)]
struct Response<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    protocol: u32,
    #[serde(rename = "requestId")]
    request_id: &'a str,
    product: &'static str,
    service: &'static str,
    #[serde(
        rename = "capabilitiesVersion",
        skip_serializing_if = "Option::is_none"
    )]
    capabilities_version: Option<u32>,
    #[serde(rename = "policyReadVersion", skip_serializing_if = "Option::is_none")]
    policy_read_version: Option<u32>,
}

/// A report is an assertion, not proof of browser or service identity. In
/// particular `Applied` must only be reported when its source can establish it.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityState {
    Supported,
    Applied,
    Unsupported,
    Unknown,
}

#[derive(Serialize)]
struct CapabilityReport {
    state: CapabilityState,
    reason: &'static str,
}

#[derive(Serialize)]
struct Capabilities {
    language: CapabilityReport,
    timezone: CapabilityReport,
    webrtc: CapabilityReport,
}

#[derive(Clone, Copy, Serialize)]
struct BrowserSettingReport {
    state: CapabilityState,
    source: &'static str,
    inheritance: &'static str,
}

#[derive(Serialize)]
struct BrowserSettingsReport {
    version: u32,
    language: BrowserSettingReport,
    timezone: BrowserSettingReport,
    webrtc: BrowserSettingReport,
}

impl BrowserSettingsReport {
    fn unavailable() -> Self {
        // The service only negotiates the browser protocol. No browser settings
        // source is wired, so a successful negotiation cannot populate this report.
        let report = BrowserSettingReport {
            state: CapabilityState::Unknown,
            source: "unknown",
            inheritance: "unknown",
        };
        Self {
            version: 1,
            language: report,
            timezone: report,
            webrtc: report,
        }
    }
}

#[derive(Serialize)]
struct CapabilitiesResponse<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    protocol: u32,
    #[serde(rename = "requestId")]
    request_id: &'a str,
    #[serde(rename = "hostIdentity")]
    host_identity: &'static str,
    service: &'static str,
    capabilities: Capabilities,
    #[serde(rename = "browserSettings")]
    browser_settings: BrowserSettingsReport,
}

fn unreported_capability() -> CapabilityReport {
    CapabilityReport {
        state: CapabilityState::Unknown,
        reason: "service-settings-unavailable",
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid browser message")
}

#[cfg(any(test, feature = "fuzzing"))]
fn serve(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    serve_with_probe(input, output, || BrowserServiceStatus::Unknown)
}

#[cfg(any(test, feature = "fuzzing"))]
fn serve_with_probe(
    input: &mut impl Read,
    output: &mut impl Write,
    mut probe: impl FnMut() -> BrowserServiceStatus,
) -> io::Result<()> {
    serve_with_policy(input, output, &mut probe, |_| None, || false)
}

fn serve_with_policy(
    input: &mut impl Read,
    output: &mut impl Write,
    mut probe: impl FnMut() -> BrowserServiceStatus,
    mut policy: impl FnMut(Option<&str>) -> Option<nrr_shared::ipc_payloads::BrowserPolicyGetResponse>,
    mut open_diagnostics: impl FnMut() -> bool,
) -> io::Result<()> {
    // Request IDs identify one response within this connection only. They are
    // untrusted correlation tokens, not proof of the caller's identity.
    let mut seen_request_ids = HashSet::new();
    for _ in 0..MAX_MESSAGES {
        let mut header = [0_u8; 4];
        match input.read_exact(&mut header[..1]) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        input.read_exact(&mut header[1..])?;
        let length = u32::from_ne_bytes(header) as usize;
        if length == 0 || length > MAX_FRAME {
            return Err(invalid());
        }
        let mut payload = vec![0; length];
        input.read_exact(&mut payload)?;
        let request: Request = serde_json::from_slice(&payload).map_err(|_| invalid())?;
        if !matches!(
            request.kind.as_str(),
            "hello"
                | "service-negotiate"
                | "capabilities-get"
                | "secondary-policy-get"
                | "open-diagnostics"
        ) || request.protocol != 1
            || request.request_id.is_empty()
            || request.request_id.len() > 64
            || !request
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid());
        }
        if request.hostname.as_deref().is_some_and(|host| {
            request.kind != "secondary-policy-get"
                || !nrr_shared::ipc_payloads::valid_browser_hostname(host)
        }) {
            return Err(invalid());
        }
        if !seen_request_ids.insert(request.request_id.clone()) {
            return Err(invalid());
        }
        let response = if request.kind == "open-diagnostics" {
            serde_json::to_vec(&serde_json::json!({
                "type": "open-diagnostics", "protocol": 1, "requestId": request.request_id,
                "opened": open_diagnostics(),
            }))
        } else if request.kind == "capabilities-get" {
            serde_json::to_vec(&CapabilitiesResponse {
                kind: "capabilities",
                protocol: 1,
                request_id: &request.request_id,
                host_identity: "unverified",
                service: "unknown",
                capabilities: Capabilities {
                    language: unreported_capability(),
                    timezone: unreported_capability(),
                    webrtc: unreported_capability(),
                },
                browser_settings: BrowserSettingsReport::unavailable(),
            })
        } else if request.kind == "secondary-policy-get" {
            let report = policy(request.hostname.as_deref());
            serde_json::to_vec(&serde_json::json!({
                "type": "secondary-policy-get", "protocol": 1, "requestId": request.request_id,
                "policy": report.map(|value| {
                    let mut data = serde_json::json!({
                        "version": value.version, "language": value.language, "timezone": value.timezone,
                        "channel": "secondary", "regionalSnapshot": value.regional_snapshot,
                        "country": value.country
                    });
                    if let Some(site_rules) = value.site_rules {
                        data["site_rules"] = serde_json::json!(site_rules);
                    }
                    if let Some(decision) = value.site_decision {
                        data["site_decision"] = serde_json::json!(decision);
                    }
                    data
                })
            }))
        } else {
            let is_probe = request.kind == "service-negotiate";
            serde_json::to_vec(&Response {
                kind: if is_probe {
                    "service-negotiate"
                } else {
                    "hello"
                },
                protocol: 1,
                request_id: &request.request_id,
                product: nrr_shared::product_identity::PRODUCT_NAME,
                capabilities_version: (!is_probe).then_some(1),
                policy_read_version: (!is_probe && cfg!(any(windows, target_os = "linux")))
                    .then_some(1),
                service: match is_probe.then(&mut probe) {
                    Some(BrowserServiceStatus::Negotiated) => "negotiated",
                    Some(BrowserServiceStatus::Unavailable) => "unavailable",
                    Some(BrowserServiceStatus::Unknown) | None => "unknown",
                },
            })
        }
        .map_err(|_| invalid())?;
        let length = u32::try_from(response.len()).map_err(|_| invalid())?;
        output.write_all(&length.to_ne_bytes())?;
        output.write_all(&response)?;
        output.flush()?;
    }
    Ok(())
}

fn with_deadline(
    work: impl FnOnce() -> io::Result<()> + Send + 'static,
    deadline: Duration,
) -> io::Result<()> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let _worker = std::thread::Builder::new()
        .name("browser-message".into())
        .spawn(move || {
            let _ = sender.send(work());
        })?;
    match receiver.recv_timeout(deadline) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "browser host expired",
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(io::Error::other("browser host stopped"))
        }
    }
}

fn launch_diagnostics() -> bool {
    #[cfg(windows)]
    return nrr_platform_windows::site_notice::WindowsBrowserDiagnostics.open_diagnostics();
    #[cfg(target_os = "linux")]
    return nrr_platform_linux::browser_diagnostics::LinuxBrowserDiagnostics.open_diagnostics();
    #[cfg(not(any(windows, target_os = "linux")))]
    false
}

pub fn run_stdio() -> io::Result<()> {
    with_deadline(
        || {
            #[cfg(windows)]
            let policy = std::cell::RefCell::new(None);
            #[cfg(windows)]
            let probe =
                || match nrr_ipc_client::browser_probe::negotiate_and_read_secondary_policy() {
                    Ok((negotiated, report)) => {
                        *policy.borrow_mut() =
                            report.map(|value| (std::time::Instant::now(), value));
                        classify_probe(Ok(negotiated))
                    }
                    Err(error) => {
                        policy.borrow_mut().take();
                        classify_probe(Err(error))
                    }
                };
            #[cfg(not(windows))]
            let probe = || PlatformBrowserProbe.negotiate();
            #[cfg(windows)]
            let read_policy = |hostname: Option<&str>| {
                if hostname.is_some() {
                    return read_browser_policy(hostname);
                }
                policy
                    .borrow_mut()
                    .take()
                    .filter(|(at, _)| at.elapsed() < Duration::from_secs(5))
                    .map(|(_, value)| value)
            };
            #[cfg(not(windows))]
            let read_policy = read_browser_policy;
            serve_with_policy(
                &mut io::stdin().lock(),
                &mut io::stdout().lock(),
                probe,
                read_policy,
                launch_diagnostics,
            )
        },
        Duration::from_secs(60),
    )
}

#[cfg(feature = "fuzzing")]
pub mod fuzz {
    pub const MAX_MESSAGE_SIZE: usize = super::MAX_FRAME;

    pub fn native_stream(bytes: &[u8]) {
        let mut output = Vec::new();
        let _ = super::serve(&mut std::io::Cursor::new(bytes), &mut output);
    }
}

#[cfg(test)]
mod tests;
