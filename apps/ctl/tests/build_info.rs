use std::{path::Path, process::Command};

#[test]
fn direct_cargo_build_reports_checkout_revision() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join(".git").exists() || std::env::var_os("NRR_BUILD_COMMIT").is_some() {
        return;
    }
    let Ok(revision) = Command::new("git")
        .current_dir(&root)
        .args(["rev-parse", "HEAD"])
        .output()
    else {
        return;
    };
    assert!(revision.status.success(), "git rev-parse failed");
    let expected = String::from_utf8(revision.stdout).expect("Git returned a non-UTF-8 revision");
    let output = Command::new(env!("CARGO_BIN_EXE_nrr-ctl"))
        .arg("build-info")
        .output()
        .expect("run nrr-ctl build-info");
    assert!(output.status.success());
    let response: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("JSON response");
    assert_eq!(response["result"]["commit"], expected.trim());
    assert!(response["result"]["source_ref"].is_string());
    assert!(response["result"]["dirty"].is_boolean());
}
