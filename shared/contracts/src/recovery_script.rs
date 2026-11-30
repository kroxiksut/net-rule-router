//! Location of the optional recovery script in the shipped payload.

use std::path::{Path, PathBuf};

/// Search only explicitly supplied package roots. Never execute the result.
pub fn find(roots: impl IntoIterator<Item = impl AsRef<Path>>) -> Option<PathBuf> {
    #[cfg(windows)]
    const SCRIPT: &str = "reset-network.ps1";
    #[cfg(not(windows))]
    const SCRIPT: &str = "reset-network.sh";
    roots
        .into_iter()
        .map(|root| root.as_ref().join("scripts").join(SCRIPT))
        .find(|path| path.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_finds_a_script_in_a_parent_or_a_directory_with_the_script_name() {
        let root = tempfile::tempdir().expect("temporary package");
        let package = root.path().join("package");
        let parent_scripts = root.path().join("scripts");
        std::fs::create_dir_all(&package).expect("package");
        std::fs::create_dir_all(&parent_scripts).expect("parent scripts");
        let name = if cfg!(windows) {
            "reset-network.ps1"
        } else {
            "reset-network.sh"
        };
        std::fs::write(parent_scripts.join(name), "not executable by this test")
            .expect("parent file");
        assert_eq!(find([&package]), None);
        let bundled = package.join("scripts").join(name);
        std::fs::create_dir_all(&bundled).expect("directory at file path");
        assert_eq!(find([&package]), None);
        std::fs::remove_dir(&bundled).expect("remove directory");
        std::fs::write(&bundled, "not executed").expect("package file");
        assert_eq!(find([&package]), Some(bundled));
    }
}
