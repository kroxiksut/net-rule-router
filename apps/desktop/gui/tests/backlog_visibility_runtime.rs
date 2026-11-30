use std::path::PathBuf;
use std::process::Command;

#[test]
fn scrolling_a_backlog_card_into_view_is_required_to_report_it_visible() {
    let executable = if cfg!(windows) {
        "qmltestrunner.exe"
    } else {
        "qmltestrunner"
    };
    let mut directories: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).collect())
        .unwrap_or_default();
    if let Some(prefixes) = std::env::var_os("CMAKE_PREFIX_PATH") {
        directories.extend(std::env::split_paths(&prefixes).map(|path| path.join("bin")));
    }
    directories.push(PathBuf::from("/usr/lib/qt6/bin"));
    let runner = std::env::var_os("NRR_QMLTESTRUNNER")
        .map(PathBuf::from)
        .or_else(|| {
            directories
                .into_iter()
                .map(|directory| directory.join(executable))
                .find(|path| path.is_file())
        });
    let Some(runner) = runner else {
        assert!(
            std::env::var_os("NRR_REQUIRE_QT_TESTS").is_none(),
            "Qt runtime tests require NRR_QMLTESTRUNNER or qmltestrunner on PATH"
        );
        eprintln!("Qt SDK absent: skipping backlog viewport runtime test");
        return;
    };
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/qml/tst_backlog_visibility.qml");
    let output = Command::new(runner)
        .env("QT_QUICK_CONTROLS_STYLE", "Basic")
        .args(["-platform", "offscreen", "-input"])
        .arg(fixture)
        .output()
        .unwrap_or_else(|error| panic!("run backlog viewport Qt test: {error}"));
    assert!(
        output.status.success(),
        "backlog viewport Qt test failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
