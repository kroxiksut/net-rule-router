use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nrr_platform_api::browser_settings_launcher::{
    BrowserSettingsLaunchError, BrowserSettingsLauncher, CHROME_DNS_SETTINGS_URL,
};

use crate::system_shell::program_files_directories;
use crate::trusted_location::{hold_chain, untrusted_writer_of, HeldChain};
use crate::win32_ffi::console_session::current_process_elevation;

pub struct WindowsBrowserSettingsLauncher;

impl BrowserSettingsLauncher for WindowsBrowserSettingsLauncher {
    fn open_chrome_dns_settings(&self) -> Result<(), BrowserSettingsLaunchError> {
        open_chrome(
            current_process_elevation(),
            program_files_directories,
            hold_trusted_chrome,
            launch_chrome,
        )
    }
}

fn open_chrome<T>(
    elevated: Option<bool>,
    roots: impl FnOnce() -> Vec<PathBuf>,
    mut hold_trusted: impl FnMut(&Path) -> Option<T>,
    launch: impl FnOnce(T, &str) -> std::io::Result<()>,
) -> Result<(), BrowserSettingsLaunchError> {
    if elevated != Some(false) {
        return Err(BrowserSettingsLaunchError::ElevatedOrUnknown);
    }
    let chrome = roots()
        .into_iter()
        .filter(|root| root.is_absolute())
        .find_map(|root| hold_trusted(&root.join(r"Google\Chrome\Application\chrome.exe")))
        .ok_or(BrowserSettingsLaunchError::TrustedChromeUnavailable)?;
    launch(chrome, CHROME_DNS_SETTINGS_URL).map_err(|_| BrowserSettingsLaunchError::LaunchFailed)
}

fn hold_trusted_chrome(path: &Path) -> Option<HeldChain> {
    let held = hold_chain(path).ok()??;
    untrusted_writer_of(&held).ok()?.is_none().then_some(held)
}

fn launch_chrome(held: HeldChain, argument: &str) -> std::io::Result<()> {
    // Keep the verified executable and its ancestor chain pinned until CreateProcess returns.
    let path = held.path();
    let directory = path
        .parent()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    Command::new(path)
        .arg(argument)
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_settings_uses_only_the_expected_executable_and_one_fixed_argument() {
        let root = PathBuf::from(r"C:\Program Files");
        let expected_program = root.join(r"Google\Chrome\Application\chrome.exe");
        let mut launched = false;
        let result = open_chrome(
            Some(false),
            || vec![PathBuf::from(r"relative\path"), root],
            |candidate| (candidate == expected_program).then(|| candidate.to_path_buf()),
            |program, argument| {
                assert_eq!(program, expected_program);
                assert_eq!(argument, "chrome://settings/security");
                launched = true;
                Ok(())
            },
        );
        assert_eq!(result, Ok(()));
        assert!(launched);
    }

    #[test]
    fn chrome_settings_declines_when_no_trusted_installation_exists() {
        let result = open_chrome(
            Some(false),
            || vec![PathBuf::from(r"C:\Program Files")],
            |_| None::<PathBuf>,
            |_, _| panic!("an absent or untrusted Chrome must never start"),
        );
        assert_eq!(
            result,
            Err(BrowserSettingsLaunchError::TrustedChromeUnavailable)
        );
    }

    #[test]
    fn chrome_settings_declines_elevated_and_unverified_tokens_before_lookup() {
        for elevation in [Some(true), None] {
            let result = open_chrome(
                elevation,
                || panic!("an elevated or unverified token must stop before lookup"),
                |_| -> Option<PathBuf> { panic!("Chrome must never be looked up") },
                |_, _| panic!("Chrome must never start"),
            );
            assert_eq!(result, Err(BrowserSettingsLaunchError::ElevatedOrUnknown));
        }
    }
}
