pub const CHROME_DNS_SETTINGS_URL: &str = "chrome://settings/security";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserSettingsLaunchError {
    Unsupported,
    ElevatedOrUnknown,
    TrustedChromeUnavailable,
    LaunchFailed,
}

pub trait BrowserSettingsLauncher {
    fn open_chrome_dns_settings(&self) -> Result<(), BrowserSettingsLaunchError>;
}

pub struct UnsupportedBrowserSettingsLauncher;

impl BrowserSettingsLauncher for UnsupportedBrowserSettingsLauncher {
    fn open_chrome_dns_settings(&self) -> Result<(), BrowserSettingsLaunchError> {
        Err(BrowserSettingsLaunchError::Unsupported)
    }
}
