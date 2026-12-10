//! An explicit terminal workflow, separate from the browser's stdio protocol.
use nrr_shared::ipc_payloads::{
    BrowserPolicyField, BrowserPolicySourceDto, BROWSER_POLICY_GET_VERSION,
};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn timezone(value: &str) -> Option<String> {
    if value.len() > 128
        || !value.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'))
        })
    {
        return None;
    }
    let path = Path::new("/usr/share/zoneinfo").join(value);
    // Existence alone would also accept metadata such as zone.tab.
    use std::io::Read;
    let mut magic = [0; 4];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut magic)
        .ok()?;
    (magic == *b"TZif").then(|| value.to_owned())
}

fn launch(executable: &Path, profile: &Path, zone: Option<&str>) -> io::Result<()> {
    let mut command = Command::new(executable);
    command
        .arg("--no-remote")
        .arg("--profile")
        .arg(profile)
        .arg("about:blank")
        .stdin(Stdio::null());
    if let Some(zone) = zone {
        command.env("TZ", zone);
    }
    if command.status()?.success() {
        Ok(())
    } else {
        Err(io::Error::other("Firefox did not exit successfully"))
    }
}

fn ask(prompt: &str) -> io::Result<bool> {
    print!("{prompt} [y/N] ");
    io::stdout().flush()?;
    let mut reply = String::new();
    io::stdin().read_line(&mut reply)?;
    Ok(reply.trim().eq_ignore_ascii_case("y"))
}

fn profile(snap: bool) -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("nrr-firefox-timezone-");
    if snap {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::other("HOME is unavailable"))?;
        if !home.is_absolute() {
            return Err(io::Error::other("HOME is not absolute"));
        }
        let common = home.join("snap/firefox/common");
        // Snap creates this directory on its first normal run.
        builder.tempdir_in(common)
    } else {
        builder.tempdir()
    }
}

pub fn run() -> io::Result<()> {
    // Native Messaging uses pipes. A browser message cannot select this mode.
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "Start this action from an interactive terminal",
        ));
    }
    if std::env::args_os().len() != 2 {
        return Err(io::Error::other("This action takes no arguments"));
    }
    let policy = nrr_browser_native_host::read_secondary_policy()
        .ok_or_else(|| io::Error::other("Cannot read the additional connection policy from NRR"))?;
    if policy.version != BROWSER_POLICY_GET_VERSION {
        return Err(io::Error::other("Unsupported NRR browser policy version"));
    }
    let BrowserPolicyField::Configured {
        source: BrowserPolicySourceDto::Secondary,
        value,
    } = policy.timezone
    else {
        return Err(io::Error::other(
            "NRR has no explicit timezone for the additional connection",
        ));
    };
    let zone = timezone(&value).ok_or_else(|| io::Error::other("Unknown NRR timezone"))?;
    let snap_binary = Path::new("/snap/bin/firefox");
    let snap = snap_binary.is_file();
    let executable = if snap {
        snap_binary
    } else {
        Path::new("/usr/bin/firefox")
    };
    if !executable.is_file() {
        return Err(io::Error::other("Firefox was not found"));
    }
    println!("Firefox will use a fresh temporary profile. The timezone applies to every tab in this session.");
    if !ask(&format!(
        "Open the temporary Firefox session with timezone {zone}?"
    ))? {
        return Ok(());
    }
    let profile = profile(snap)?;
    launch(executable, profile.path(), Some(&zone))?;
    if ask("Reopen the same temporary profile with the inherited timezone?")? {
        launch(executable, profile.path(), None)?;
    }
    profile.close()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_value_cannot_select_a_path_or_a_non_zone_file() {
        for value in [
            "",
            "/etc/localtime",
            "../UTC",
            "America/../UTC",
            "zone.tab",
            "America//Toronto",
        ] {
            assert_eq!(timezone(value), None, "{value}");
        }
        assert_eq!(
            timezone("America/Toronto").as_deref(),
            Some("America/Toronto")
        );
    }
}
