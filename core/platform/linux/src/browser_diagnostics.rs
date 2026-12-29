use nrr_platform_api::browser_service::BrowserDiagnosticsLauncher;
use nrr_shared::product_identity::BinaryRole;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

pub struct LinuxBrowserDiagnostics;

impl BrowserDiagnosticsLauncher for LinuxBrowserDiagnostics {
    fn open_diagnostics(&self) -> bool {
        let Ok(host) = std::env::current_exe() else {
            return false;
        };
        let Some(dir) = host.parent() else {
            return false;
        };
        let gui = dir.join(BinaryRole::Gui.unix_file_name());
        if !root_owned_entry(&gui, false)
            || !dir.ancestors().all(|parent| root_owned_entry(parent, true))
        {
            return false;
        }
        Command::new(gui)
            .arg("--section=diagnostics")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
}

fn root_owned_entry(path: &Path, directory: bool) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|entry| {
        entry.uid() == 0
            && entry.mode() & 0o022 == 0
            && if directory {
                entry.is_dir()
            } else {
                entry.is_file() && entry.mode() & 0o111 != 0
            }
    })
}
