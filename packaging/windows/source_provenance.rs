use std::{env, fs, path::Path, process::Command};

const SOURCE_ENV: [&str; 3] = ["NRR_BUILD_COMMIT", "NRR_BUILD_REF", "NRR_BUILD_DIRTY"];

pub fn product_version(root: &Path, version: &str) -> String {
    let (commit, reference, dirty) = source_revision(root);
    let reference = encode_ref(&reference);
    let dirty = dirty.map_or("unknown", |value| if value { "true" } else { "false" });
    format!("{version} | ref={reference} | sha={commit} | dirty={dirty}")
}

pub fn source_revision(root: &Path) -> (String, String, Option<bool>) {
    let archive_path = root.join("packaging/source-revision.txt");
    println!("cargo:rerun-if-changed={}", archive_path.display());
    for key in SOURCE_ENV.into_iter().chain(["GITHUB_REF", "GITHUB_SHA"]) {
        println!("cargo:rerun-if-env-changed={key}");
    }

    if let Some(commit) = env::var(SOURCE_ENV[0]).ok().filter(|value| is_sha(value)) {
        (
            commit,
            env::var(SOURCE_ENV[1]).unwrap_or_else(|_| "unknown".into()),
            env::var(SOURCE_ENV[2])
                .ok()
                .and_then(|value| value.parse::<bool>().ok()),
        )
    } else if root.join(".git").exists() {
        checkout_revision(root)
    } else if let Some(commit) = fs::read_to_string(archive_path)
        .ok()
        .and_then(|record| record.lines().next().map(str::to_owned))
        .filter(|value| is_sha(value))
    {
        (commit, "unknown".into(), Some(false))
    } else {
        ("unknown".into(), "unknown".into(), None)
    }
}

fn checkout_revision(root: &Path) -> (String, String, Option<bool>) {
    let branch = git(root, &["symbolic-ref", "--quiet", "HEAD"]);
    for name in [
        "HEAD",
        "index",
        branch.as_deref().unwrap_or("packed-refs"),
        "packed-refs",
    ] {
        if let Some(path) = git(root, &["rev-parse", "--git-path", name]) {
            let path = root.join(path);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
    if let Some(paths) = git(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    ) {
        for path in paths.split_terminator('\0') {
            if path.contains(['\r', '\n']) {
                continue;
            }
            let path = root.join(path);
            if path.is_file() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }

    let commit = git(root, &["rev-parse", "HEAD"])
        .filter(|value| is_sha(value))
        .unwrap_or_else(|| "unknown".into());
    let reference = env::var("GITHUB_REF")
        .ok()
        .filter(|_| env::var("GITHUB_SHA").as_deref() == Ok(commit.as_str()))
        .or(branch)
        .or_else(|| {
            git(root, &["describe", "--exact-match", "--tags", "HEAD"])
                .map(|tag| format!("refs/tags/{tag}"))
        })
        .unwrap_or_else(|| "detached".into());
    let dirty = git(root, &["status", "--porcelain", "--untracked-files=normal"])
        .map(|output| !output.is_empty());
    (commit, reference, dirty)
}

fn is_sha(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

// Keep Git's Unicode names lossless without feeding RC or CMake syntax into
// the generated resource. Package metadata decodes the percent escapes.
fn encode_ref(reference: &str) -> String {
    let reference = reference.trim();
    let reference = reference.strip_prefix("refs/heads/").unwrap_or(reference);
    if reference.is_empty() {
        return "unknown".into();
    }
    let mut encoded = String::new();
    for byte in reference.bytes() {
        if byte.is_ascii_alphanumeric() || b"/._-".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()
        .map(|value| value.trim_end_matches(['\r', '\n']).to_owned())
}
