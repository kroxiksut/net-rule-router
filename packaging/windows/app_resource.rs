// Shared by the build scripts of every Windows executable through `include!`,
// so the icon and version block have one template: `app.rc.in` beside this file.

use std::env;
use std::fs;
use std::path::Path;

include!("version_rank.rs");
mod source_provenance {
    include!("source_provenance.rs");
}

/// Fills the template for the binary `bin` and links the result into it alone.
pub fn embed(repo_root: &Path, bin: &str, description: &str) {
    let template_path = repo_root.join("packaging/windows/app.rc.in");
    let icon_path = repo_root.join("assets/icons/app/app.ico");
    let helper_path = repo_root.join("packaging/windows/app_resource.rs");
    let rank_path = repo_root.join("packaging/windows/version_rank.rs");
    for path in [&template_path, &icon_path, &helper_path, &rank_path] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let var = |key: &str| env::var(key).unwrap_or_else(|error| panic!("{key}: {error}"));
    let version = var("CARGO_PKG_VERSION");
    let template = fs::read_to_string(&template_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", template_path.display()));
    // The installers order builds by this block; the fourth field is the
    // pre-release.
    let rank =
        prerelease_rank(&var("CARGO_PKG_VERSION_PRE")).unwrap_or_else(|error| panic!("{error}"));
    let version_commas = format!(
        "{},{},{},{rank}",
        var("CARGO_PKG_VERSION_MAJOR"),
        var("CARGO_PKG_VERSION_MINOR"),
        var("CARGO_PKG_VERSION_PATCH")
    );
    // rc reads a backslash in a string literal as an escape.
    let icon = icon_path.display().to_string().replace('\\', "/");
    let script = template
        .replace("@APP_ICON_PATH@", &icon)
        .replace("@NRR_VERSION_COMMAS@", &version_commas)
        .replace("@NRR_VERSION@", &version)
        .replace(
            "@NRR_PRODUCT_VERSION@",
            &source_provenance::product_version(repo_root, &version),
        )
        .replace("@NRR_FILE_DESCRIPTION@", description)
        .replace("@NRR_ORIGINAL_FILENAME@", &format!("{bin}.exe"));

    let out = Path::new(&var("OUT_DIR")).join(format!("{bin}.rc"));
    fs::write(&out, script).unwrap_or_else(|error| panic!("write {}: {error}", out.display()));
    embed_resource::compile_for(&out, [bin], embed_resource::NONE);
}
