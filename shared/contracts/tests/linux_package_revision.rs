#![cfg(target_os = "linux")]
#![allow(clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const REAL_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const FALSE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn executable(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write fixture executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("make fixture executable");
}

fn inspect(binary_response: &str) -> String {
    let temp = tempfile::tempdir().expect("temporary directory");
    let fixture = temp.path().join("nrr-ctl");
    let response = temp.path().join("response.json");
    fs::write(&response, binary_response).expect("write binary response");
    executable(
        &fixture,
        "#!/bin/sh\n[ \"$1\" = build-info ] || exit 1\ncat \"$(dirname \"$0\")/response.json\"\n",
    );
    fs::create_dir(temp.path().join(".git")).expect("fake checkout");
    executable(
        &temp.path().join("git"),
        &format!("#!/bin/sh\nprintf '%s\\n' '{FALSE_SHA}'\n"),
    );
    let helper =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/lib/linux-package-revision.sh");
    let output = Command::new("bash")
        .arg(helper)
        .arg(&fixture)
        .current_dir(temp.path())
        .env("NRR_BUILD_COMMIT", FALSE_SHA)
        .env("NRR_BUILD_DIRTY", "false")
        .env("NRR_BUILD_REF", "misleading-ref")
        .env("PATH", format!("{}:/usr/bin:/bin", temp.path().display()))
        .output()
        .expect("run production revision helper");
    assert!(
        output.status.success(),
        "revision helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 revision output")
}

#[test]
fn archive_uses_binary_revision_even_when_environment_and_git_disagree() {
    let response = format!(
        r#"{{"command":"build-info","ok":true,"result":{{"commit":"{REAL_SHA}","dirty":true,"version":"0.1.1"}},"schema_version":1}}"#
    );
    assert_eq!(
        inspect(&response),
        format!("{REAL_SHA}\ntrue\n\"unknown\"\n")
    );
}

#[test]
fn archive_uses_binary_branch_instead_of_environment_or_checkout() {
    let response = format!(
        r#"{{"command":"build-info","ok":true,"result":{{"commit":"{REAL_SHA}","dirty":true,"source_ref":"feature/dns","version":"0.1.1"}},"schema_version":1}}"#
    );
    assert_eq!(
        inspect(&response),
        format!("{REAL_SHA}\ntrue\n\"feature/dns\"\n")
    );
}

#[test]
fn archive_with_missing_branch_keeps_branch_unknown() {
    let response = format!(
        r#"{{"command":"build-info","ok":true,"result":{{"commit":"{REAL_SHA}","dirty":true,"source_ref":null,"version":"0.1.1"}},"schema_version":1}}"#
    );
    assert_eq!(
        inspect(&response),
        format!("{REAL_SHA}\ntrue\n\"unknown\"\n")
    );
}

#[test]
fn archive_preserves_json_escaped_unicode_branch() {
    let branch = "ветка/quoted\"slash\\test";
    let literal = serde_json::to_string(branch).expect("encode branch");
    let response = format!(
        r#"{{"command":"build-info","ok":true,"result":{{"commit":"{REAL_SHA}","dirty":true,"source_ref":{literal},"version":"0.1.1"}},"schema_version":1}}"#
    );
    assert_eq!(inspect(&response), format!("{REAL_SHA}\ntrue\n{literal}\n"));
}

#[test]
fn archive_rejects_branch_with_control_characters() {
    let response = format!(
        r#"{{"command":"build-info","ok":true,"result":{{"commit":"{REAL_SHA}","dirty":true,"source_ref":"evil\nname","version":"0.1.1"}},"schema_version":1}}"#
    );
    assert_eq!(inspect(&response), "unknown\nnull\n\"unknown\"\n");
}

#[test]
fn corrupt_binary_response_does_not_claim_a_clean_or_known_revision() {
    for response in [
        "not json",
        r#"{"command":"build-info","ok":true,"result":{"commit":"not-a-sha","dirty":false},"schema_version":1}"#,
        r#"{"command":"build-info","ok":false,"result":{"commit":"0123456789abcdef0123456789abcdef01234567","dirty":false},"schema_version":1}"#,
        r#"{"command":"build-info","ok":true,"result":{"commit":"0123456789abcdef0123456789abcdef01234567"},"schema_version":1}"#,
        r#"{"command":"build-info","ok":true,"result":{"commit":"0123456789abcdef0123456789abcdef01234567","dirty":true,"dirty":false},"schema_version":1}"#,
    ] {
        assert_eq!(inspect(response), "unknown\nnull\n\"unknown\"\n");
    }
}
