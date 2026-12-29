//! Cross-platform port for a narrow browser-to-service negotiation.
//!
//! An implementation must authenticate the service before sending a frame and
//! fail closed on every identity or protocol error. A successful result says
//! only that negotiation succeeded; it does not authenticate the browser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserServiceStatus {
    Negotiated,
    Unavailable,
    Unknown,
}

pub trait BrowserServiceProbe {
    /// Attempt the narrow service negotiation.
    fn negotiate(&self) -> BrowserServiceStatus;
}

pub trait BrowserDiagnosticsLauncher {
    /// Ask the installed GUI to open Diagnostics without starting a site check.
    fn open_diagnostics(&self) -> bool;
}
