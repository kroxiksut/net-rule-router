//! Current-user browser profile locations on Linux.

use nrr_platform_api::browser_extension_inventory::{
    detect_installations, inspect_known_roots, BrowserExtensionInventory, BrowserFamily,
    BrowserInstallation, BrowserInventory, BrowserLauncher, BrowserRoot,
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
            (BrowserFamily::Yandex, "yandex-browser"),
        ] {
            roots.push(BrowserRoot {
                browser,
                installation: BrowserInstallation::Native,
                path: config.join(path),
            });
        }
        for (installation, path) in [
            (BrowserInstallation::Native, ".mozilla/firefox"),
            (
                BrowserInstallation::Snap,
                "snap/firefox/common/.mozilla/firefox",
            ),
            (
                BrowserInstallation::Flatpak,
                ".var/app/org.mozilla.firefox/.mozilla/firefox",
            ),
        ] {
            roots.push(BrowserRoot {
                browser: BrowserFamily::Firefox,
                installation,
                path: home.join(path),
            });
        }
        let mut inventory = inspect_known_roots(&roots);
        let (installations, incomplete) = detect_installations(&browser_launchers(&home));
        inventory.installations = installations;
        inventory.incomplete |= incomplete;
        inventory
    }
}

fn browser_launchers(home: &std::path::Path) -> Vec<BrowserLauncher> {
    let mut launchers = Vec::new();
    for (browser, installation, path) in [
        (
            BrowserFamily::Chrome,
            BrowserInstallation::Native,
            "/opt/google/chrome/google-chrome",
        ),
        (
            BrowserFamily::Chrome,
            BrowserInstallation::Native,
            "/usr/bin/google-chrome-stable",
        ),
        (
            BrowserFamily::Edge,
            BrowserInstallation::Native,
            "/opt/microsoft/msedge/msedge",
        ),
        (
            BrowserFamily::Chromium,
            BrowserInstallation::Native,
            "/usr/lib/chromium/chromium",
        ),
        (
            BrowserFamily::Firefox,
            BrowserInstallation::Native,
            "/usr/lib/firefox/firefox",
        ),
        (
            BrowserFamily::Firefox,
            BrowserInstallation::Native,
            "/opt/firefox/firefox",
        ),
        (
            BrowserFamily::Firefox,
            BrowserInstallation::Snap,
            "/snap/bin/firefox",
        ),
        (
            BrowserFamily::Chromium,
            BrowserInstallation::Snap,
            "/snap/bin/chromium",
        ),
        (
            BrowserFamily::Yandex,
            BrowserInstallation::Native,
            "/opt/yandex/browser/browser",
        ),
        (
            BrowserFamily::Opera,
            BrowserInstallation::Native,
            "/usr/bin/opera",
        ),
    ] {
        launchers.push(BrowserLauncher {
            browser,
            installation,
            path: path.into(),
        });
    }
    for base in [
        home.join(".local/share/flatpak/exports/bin"),
        "/var/lib/flatpak/exports/bin".into(),
    ] {
        launchers.push(BrowserLauncher {
            browser: BrowserFamily::Firefox,
            installation: BrowserInstallation::Flatpak,
            path: base.join("org.mozilla.firefox"),
        });
    }
    launchers
}
