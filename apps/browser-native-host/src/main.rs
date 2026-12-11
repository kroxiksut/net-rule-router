#[cfg(target_os = "linux")]
mod firefox_session;

fn main() {
    #[cfg(windows)]
    let _ = nrr_platform_windows::dll_search::restrict_dll_search();
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--firefox-timezone-session"))
    {
        if let Err(error) = firefox_session::run() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--nrr-browser-peer-worker"))
    {
        std::process::exit(if nrr_platform_linux::browser_peer::run_worker() {
            0
        } else {
            1
        });
    }
    let _ = nrr_browser_native_host::run_stdio();
}
