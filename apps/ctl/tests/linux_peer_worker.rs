#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};

#[test]
fn peer_worker_rejects_invalid_descriptor_without_entering_cli_parser() {
    let output = Command::new(env!("CARGO_BIN_EXE_nrr-ctl"))
        .arg("--nrr-browser-peer-worker")
        .stdin(Stdio::null())
        .output()
        .expect("start nrr-ctl peer worker");
    assert!(!output.status.success(), "invalid peer must be rejected");
    assert!(
        output.stdout.is_empty(),
        "worker must not emit a CLI response"
    );
}
