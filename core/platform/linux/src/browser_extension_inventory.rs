//! Current-user browser profile locations on Linux.

use nrr_platform_api::browser_extension_inventory::{
    inspect_known_roots, BrowserExtensionInventory, BrowserFamily, BrowserInventory, BrowserRoot,
};
use std::path::PathBuf;

pub struct LinuxBrowserExtensionInventory;

impl BrowserExtensionInventory for LinuxBrowserExtensionInventory {
    fn inspect(&self) -> BrowserInventory {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return BrowserInventory {
                incomplete: true,
                ..BrowserInventory::default()
            };
        };
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        let mut roots = Vec::new();
        for (browser, path) in [
            (BrowserFamily::Chrome, "google-chrome"),
            (BrowserFamily::Edge, "microsoft-edge"),
            (BrowserFamily::Chromium, "chromium"),
        ] {
            roots.push(BrowserRoot {
                browser,
                path: config.join(path),
            });
        }
        for path in [
            ".mozilla/firefox",
            "snap/firefox/common/.mozilla/firefox",
            ".var/app/org.mozilla.firefox/.mozilla/firefox",
        ] {
            roots.push(BrowserRoot {
                browser: BrowserFamily::Firefox,
                path: home.join(path),
            });
        }
        inspect_known_roots(&roots)
    }
}
