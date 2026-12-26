//! Current-user browser profile locations on Windows.

use nrr_platform_api::browser_extension_inventory::{
    inspect_known_roots, BrowserExtensionInventory, BrowserFamily, BrowserInventory, BrowserRoot,
};
use std::path::PathBuf;

pub struct WindowsBrowserExtensionInventory;

impl BrowserExtensionInventory for WindowsBrowserExtensionInventory {
    fn inspect(&self) -> BrowserInventory {
        let mut roots = Vec::new();
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            for (browser, path) in [
                (BrowserFamily::Chrome, "Google/Chrome/User Data"),
                (BrowserFamily::Edge, "Microsoft/Edge/User Data"),
                (BrowserFamily::Chromium, "Chromium/User Data"),
            ] {
                roots.push(BrowserRoot {
                    browser,
                    path: local.join(path),
                });
            }
        }
        if let Some(roaming) = std::env::var_os("APPDATA").map(PathBuf::from) {
            roots.push(BrowserRoot {
                browser: BrowserFamily::Firefox,
                path: roaming.join("Mozilla/Firefox/Profiles"),
            });
        }
        inspect_known_roots(&roots)
    }
}
