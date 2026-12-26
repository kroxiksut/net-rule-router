#[cfg(target_os = "windows")]
mod app_resource {
    include!("../../packaging/windows/app_resource.rs");
}

#[allow(dead_code)]
#[path = "../../packaging/windows/source_provenance.rs"]
mod source_provenance;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../packaging/windows/source_provenance.rs");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (commit, reference, dirty) = source_provenance::source_revision(&root);
    if commit != "unknown" {
        println!("cargo:rustc-env=NRR_BUILD_COMMIT={commit}");
        if reference.len() <= 256 && !reference.chars().any(char::is_control) {
            println!("cargo:rustc-env=NRR_BUILD_REF={reference}");
        }
        if let Some(dirty) = dirty {
            println!("cargo:rustc-env=NRR_BUILD_DIRTY={dirty}");
        }
    }
    #[cfg(target_os = "windows")]
    {
        app_resource::embed(&root, "nrr-ctl", "NetRuleRouter (diagnostics)");
    }
}
