//! Current-user browser profile locations on Windows.

use nrr_platform_api::browser_extension_inventory::{
    detect_installations, inspect_known_roots, BrowserExtensionInventory, BrowserFamily,
    BrowserInstallation, BrowserInventory, BrowserLauncher, BrowserRoot,
};
use std::path::PathBuf;

pub struct WindowsBrowserExtensionInventory;

impl BrowserExtensionInventory for WindowsBrowserExtensionInventory {
    fn inspect(&self) -> BrowserInventory {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let roaming = std::env::var_os("APPDATA").map(PathBuf::from);
        let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let missing_roots = local.is_none() || roaming.is_none() || program_files.is_none();
        let mut inventory = inspect_known_roots(&browser_roots(local.clone(), roaming));
        let bases = [
            local,
            program_files,
            std::env::var_os("ProgramFiles(x86)").map(PathBuf::from),
        ];
        let (installations, incomplete) = detect_installations(&browser_launchers(&bases));
        inventory.installations = installations;
        inventory.incomplete |= incomplete || missing_roots;
        inventory
    }
}

fn browser_launchers(bases: &[Option<PathBuf>]) -> Vec<BrowserLauncher> {
    let mut launchers = Vec::new();
    for base in bases.iter().flatten().filter(|path| path.is_absolute()) {
        for (browser, path) in [
            (
                BrowserFamily::Chrome,
                "Google/Chrome/Application/chrome.exe",
            ),
            (BrowserFamily::Edge, "Microsoft/Edge/Application/msedge.exe"),
            (BrowserFamily::Chromium, "Chromium/Application/chrome.exe"),
            (BrowserFamily::Firefox, "Mozilla Firefox/firefox.exe"),
            (
                BrowserFamily::Firefox,
                "Programs/Mozilla Firefox/firefox.exe",
            ),
            (
                BrowserFamily::Yandex,
                "Yandex/YandexBrowser/Application/browser.exe",
            ),
            (BrowserFamily::Opera, "Programs/Opera/launcher.exe"),
            (BrowserFamily::Opera, "Opera/launcher.exe"),
        ] {
            launchers.push(BrowserLauncher {
                browser,
                installation: BrowserInstallation::Native,
                path: base.join(path),
            });
        }
    }
    launchers
}

fn browser_roots(local: Option<PathBuf>, roaming: Option<PathBuf>) -> Vec<BrowserRoot> {
    let mut roots = Vec::new();
    if let Some(local) = local {
        for (browser, path) in [
            (BrowserFamily::Chrome, "Google/Chrome/User Data"),
            (BrowserFamily::Edge, "Microsoft/Edge/User Data"),
            (BrowserFamily::Chromium, "Chromium/User Data"),
            (BrowserFamily::Yandex, "Yandex/YandexBrowser/User Data"),
        ] {
            roots.push(BrowserRoot {
                browser,
                installation: BrowserInstallation::Native,
                path: local.join(path),
            });
        }
    }
    if let Some(roaming) = roaming {
        roots.push(BrowserRoot {
            browser: BrowserFamily::Firefox,
            installation: BrowserInstallation::Native,
            path: roaming.join("Mozilla/Firefox/Profiles"),
        });
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchers_cover_user_and_machine_locations_without_profiles() {
        let user = tempfile::tempdir().expect("user fixture");
        let machine = tempfile::tempdir().expect("machine fixture");
        for path in [
            user.path()
                .join("Yandex/YandexBrowser/Application/browser.exe"),
            machine.path().join("Microsoft/Edge/Application/msedge.exe"),
        ] {
            std::fs::create_dir_all(path.parent().expect("launcher parent")).expect("directory");
            std::fs::write(path, "fixture").expect("launcher");
        }
        let (found, incomplete) = detect_installations(&browser_launchers(&[
            Some(user.path().to_owned()),
            Some(machine.path().to_owned()),
        ]));
        assert!(!incomplete);
        assert!(found
            .iter()
            .any(|entry| entry.browser == BrowserFamily::Yandex));
        assert!(found
            .iter()
            .any(|entry| entry.browser == BrowserFamily::Edge));
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn yandex_uses_its_own_current_user_profile_root() {
        let local = PathBuf::from("local");
        let roots = browser_roots(Some(local.clone()), None);
        let yandex = roots
            .iter()
            .find(|root| root.browser == BrowserFamily::Yandex)
            .expect("Yandex root");
        assert_eq!(yandex.installation, BrowserInstallation::Native);
        assert_eq!(yandex.path, local.join("Yandex/YandexBrowser/User Data"));
    }
}
