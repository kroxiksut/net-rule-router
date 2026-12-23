#![cfg(target_os = "linux")]

use std::fs;
use std::process::Command;

#[test]
fn archive_installs_when_libexec_parent_does_not_yet_exist() {
    let temp = tempfile::tempdir().expect("temporary installation root");
    let payload = temp.path().join("payload");
    let destination = temp.path().join("usr/libexec/netrulerouter");
    fs::create_dir(&payload).expect("create payload");
    fs::write(payload.join("service"), b"new service").expect("write payload");
    let script = fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/linux/tarball/install.sh"),
    )
    .expect("read installer");
    let stage = script
        .split("nrr_cyan \"==> $NRR_SERVICE_INSTALL_DIR\"")
        .nth(1)
        .and_then(|s| s.split("if command -v restorecon").next())
        .expect("find actual installer staging commands");
    let status = Command::new("bash")
        .arg("-eu")
        .arg("-c")
        .arg(stage)
        .env("payload", payload)
        .env("NRR_SERVICE_INSTALL_DIR", &destination)
        .status()
        .expect("execute installer staging");
    assert!(status.success(), "staging failed with absent parent");
    assert_eq!(
        fs::read(destination.join("service")).expect("read staged service"),
        b"new service"
    );
}
