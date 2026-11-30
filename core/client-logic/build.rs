#[path = "build_support/search_catalog.rs"]
mod search_catalog;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::path::Path::new("search");
    println!("cargo:rerun-if-changed={}", dir.display());
    let catalog = search_catalog::collect(dir)?;
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").ok_or("OUT_DIR is missing")?);
    std::fs::write(output.join("search_catalog.json"), catalog)?;
    Ok(())
}
