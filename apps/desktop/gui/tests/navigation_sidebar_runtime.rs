use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn runner() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("NRR_QMLTESTRUNNER") {
        return Some(PathBuf::from(path));
    }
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
    directories
        .into_iter()
        .map(|directory| directory.join(executable))
        .find(|path| path.is_file())
}

fn file_url(path: &Path) -> String {
    let path = path.to_string_lossy();
    let path = path
        .strip_prefix("\\\\?\\")
        .unwrap_or(&path)
        .replace('\\', "/");
    format!(
        "file://{}{path}",
        if path.starts_with('/') { "" } else { "/" }
    )
}

fn native_context_runner(root: &Path, scratch: &Path, qt_runner: &Path) -> PathBuf {
    let build = scratch.join("native-context-build");
    let qt_prefix = qt_runner
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("Qt runner prefix"));
    let source = root.join("apps/desktop/gui/tests/qml/native_context");
    let source_text = source.to_string_lossy();
    let source_text = source_text.strip_prefix("\\\\?\\").unwrap_or(&source_text);
    let configure = Command::new("cmake")
        .arg("-S")
        .arg(source_text)
        .arg("-B")
        .arg(&build)
        .arg(format!("-DCMAKE_PREFIX_PATH={}", qt_prefix.display()))
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .output()
        .unwrap_or_else(|error| panic!("configure Qt native-context test: {error}"));
    assert!(
        configure.status.success(),
        "configure native-context test: {}",
        String::from_utf8_lossy(&configure.stderr)
    );
    let compiled = Command::new("cmake")
        .args(["--build"])
        .arg(&build)
        .args(["--config", "Release", "--parallel", "2"])
        .output()
        .unwrap_or_else(|error| panic!("build Qt native-context test: {error}"));
    assert!(
        compiled.status.success(),
        "build native-context test: {}\n{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = if cfg!(windows) {
        "nrr_search_native_context_test.exe"
    } else {
        "nrr_search_native_context_test"
    };
    [
        build.join("Release").join(executable),
        build.join(executable),
    ]
    .into_iter()
    .find(|path| path.is_file())
    .unwrap_or_else(|| panic!("Qt native-context test executable"))
}

fn run_qml_fixture(runner: &Path, case: &Path, fixture: &str) {
    let output = case.join(format!("{fixture}.log"));
    let log = std::fs::File::create(&output)
        .unwrap_or_else(|error| panic!("create {}: {error}", output.display()));
    let errors = log
        .try_clone()
        .unwrap_or_else(|error| panic!("clone log handle: {error}"));
    let mut command = Command::new(runner);
    command
        .arg("-input")
        .arg(case.join(fixture))
        .env("QT_QPA_PLATFORM", "offscreen")
        .env("QT_QUICK_BACKEND", "software")
        .env("QT_QUICK_CONTROLS_STYLE", "Fusion")
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(errors));
    if cfg!(windows) {
        if let Some(windows) = std::env::var_os("WINDIR") {
            command.env("QT_QPA_FONTDIR", PathBuf::from(windows).join("Fonts"));
        }
    }
    let mut child = command
        .spawn()
        .unwrap_or_else(|error| panic!("launch {}: {error}", runner.display()));
    // The full window takes longer to start and tear down on software-rendered
    // Qt. Keep a separate finite deadline for every child process.
    let budget = if fixture == "tst_search_window.qml" {
        Duration::from_secs(90)
    } else {
        Duration::from_secs(60)
    };
    let deadline = Instant::now() + budget;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .unwrap_or_else(|error| panic!("wait for {fixture}: {error}"))
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "{fixture} timed out; evidence {}:\n{}",
                output.display(),
                std::fs::read_to_string(&output).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "{fixture} exited with {status}; evidence {}:\n{}",
        output.display(),
        std::fs::read_to_string(&output).unwrap_or_default()
    );
}

#[test]
fn every_sidebar_submenu_keeps_a_hit_rectangle_and_accepts_mouse_and_space() {
    let Some(runner) = runner() else {
        assert!(
            std::env::var_os("NRR_REQUIRE_QT_TESTS").is_none(),
            "Qt runtime tests are required; set NRR_QMLTESTRUNNER or provide the Qt SDK on PATH/CMAKE_PREFIX_PATH"
        );
        eprintln!("Qt SDK absent: skipping real sidebar input tests (NRR_REQUIRE_QT_TESTS makes this an error)");
        return;
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap_or_else(|error| panic!("resolve checkout: {error}"));
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let scratch = std::env::temp_dir().join(format!("nrr-sidebar-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(&scratch)
        .unwrap_or_else(|error| panic!("create test directory: {error}"));
    let context_runner = native_context_runner(&root, &scratch, &runner);
    let locale: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("locales/ru.json"))
            .unwrap_or_else(|error| panic!("read Russian locale: {error}")),
    )
    .unwrap_or_else(|error| panic!("parse Russian locale: {error}"));
    let search_catalog: serde_json::Value =
        serde_json::from_str(nrr_client_logic::search_navigation::catalog_source())
            .unwrap_or_else(|error| panic!("parse search catalog: {error}"));
    for mode in ["light", "dark"] {
        for scale in [100, 160] {
            let case = scratch.join(format!("{mode}-{scale}"));
            std::fs::create_dir_all(&case).unwrap_or_else(|error| panic!("create case: {error}"));
            let settings = serde_json::json!({
                "mode": mode, "scale": scale, "locale": locale, "searchCatalog": search_catalog,
                "assets": file_url(&root.join("assets")),
                "output": case.join("capture").to_string_lossy().replace('\\', "/"),
            });
            let mut fixture = include_str!("qml/tst_navigation.qml").replace(
                "property var testSettings: ({})",
                &format!("property var testSettings: ({settings})"),
            );
            for directory in ["components", "theme"] {
                fixture = fixture.replace(
                    &format!("\"../../../qml/{directory}\""),
                    &format!(
                        "\"{}\"",
                        file_url(&root.join("apps/desktop/qml").join(directory))
                    ),
                );
            }
            fixture = fixture.replace(
                "\"../../../qml/lib/search_navigation.js\"",
                &format!(
                    "\"{}\"",
                    file_url(&root.join("apps/desktop/qml/lib/search_navigation.js"))
                ),
            );
            std::fs::write(case.join("tst_navigation.qml"), fixture)
                .unwrap_or_else(|error| panic!("write fixture: {error}"));
            let window_fixture = include_str!("qml/tst_search_window.qml")
                .replace(
                    "property var testSettings: ({})",
                    &format!("property var testSettings: ({settings})"),
                )
                .replace(
                    "\"../../../qml\"",
                    &format!("\"{}\"", file_url(&root.join("apps/desktop/qml"))),
                )
                .replace(
                    "\"../../../qml/lib/rules.js\"",
                    &format!(
                        "\"{}\"",
                        file_url(&root.join("apps/desktop/qml/lib/rules.js"))
                    ),
                );
            std::fs::write(case.join("tst_search_window.qml"), window_fixture)
                .unwrap_or_else(|error| panic!("write window fixture: {error}"));
            let service_fixture = include_str!("qml/tst_service_start_unknown.qml")
                .replace(
                    "property var testSettings: ({})",
                    &format!("property var testSettings: ({settings})"),
                )
                .replace(
                    "\"../../../qml\"",
                    &format!("\"{}\"", file_url(&root.join("apps/desktop/qml"))),
                );
            std::fs::write(case.join("tst_service_start_unknown.qml"), service_fixture)
                .unwrap_or_else(|error| panic!("write service fixture: {error}"));
            for (name, source) in [
                (
                    "tst_dns_compatibility_card.qml",
                    include_str!("qml/tst_dns_compatibility_card.qml"),
                ),
                (
                    "tst_vpn_gateway_helper.qml",
                    include_str!("qml/tst_vpn_gateway_helper.qml"),
                ),
            ] {
                let mut fixture = source.to_owned();
                for directory in ["components", "theme"] {
                    fixture = fixture.replace(
                        &format!("\"../../../qml/{directory}\""),
                        &format!(
                            "\"{}\"",
                            file_url(&root.join("apps/desktop/qml").join(directory))
                        ),
                    );
                }
                std::fs::write(case.join(name), fixture)
                    .unwrap_or_else(|error| panic!("write {name}: {error}"));
            }
            // QuickTest runs the files sequentially. Give each independent
            // suite its own deadline so their cumulative time cannot cut a
            // later suite short while it is still passing tests.
            for fixture in [
                "tst_dns_compatibility_card.qml",
                "tst_navigation.qml",
                "tst_search_window.qml",
                "tst_service_start_unknown.qml",
                "tst_vpn_gateway_helper.qml",
            ] {
                run_qml_fixture(&runner, &case, fixture);
            }
            if mode == "light" && scale == 100 {
                let browser_fixture = include_str!("qml/tst_browser_extension_settings.qml")
                    .replace(
                        "\"../../../qml/sections/settings\"",
                        &format!(
                            "\"{}\"",
                            file_url(&root.join("apps/desktop/qml/sections/settings"))
                        ),
                    )
                    .replace(
                        "\"../../../qml/theme\"",
                        &format!("\"{}\"", file_url(&root.join("apps/desktop/qml/theme"))),
                    );
                let browser_name = "tst_browser_extension_settings.qml";
                std::fs::write(case.join(browser_name), browser_fixture)
                    .unwrap_or_else(|error| panic!("write browser fixture: {error}"));
                run_qml_fixture(&runner, &case, browser_name);
                let merge_fixture = include_str!("qml/tst_merge_linked_exports.qml");
                let mut merge_fixture = merge_fixture.to_owned();
                for source in ["", "/flows", "/lib/rules.js"] {
                    merge_fixture = merge_fixture.replace(
                        &format!("\"../../../qml{source}\""),
                        &format!(
                            "\"{}\"",
                            file_url(&root.join(format!("apps/desktop/qml{source}")))
                        ),
                    );
                }
                let merge_name = "tst_merge_linked_exports.qml";
                std::fs::write(case.join(merge_name), merge_fixture)
                    .unwrap_or_else(|error| panic!("write merge fixture: {error}"));
                run_qml_fixture(&runner, &case, merge_name);
                let mut command = Command::new(&context_runner);
                command.arg("-input").arg(case.join("tst_navigation.qml"))
                    .arg("EntireNavigationRail::test_search_opens_result_with_native_sequence_requirements_by_mouse")
                    .env("QT_QPA_PLATFORM", "offscreen")
                    .env("QT_QUICK_BACKEND", "software")
                    .env("QT_QUICK_CONTROLS_STYLE", "Fusion");
                if cfg!(windows) {
                    let paths = std::iter::once(runner.parent().expect("Qt bin").to_path_buf())
                        .chain(
                            std::env::var_os("PATH").into_iter().flat_map(|paths| {
                                std::env::split_paths(&paths).collect::<Vec<_>>()
                            }),
                        );
                    command.env("PATH", std::env::join_paths(paths).expect("Qt PATH"));
                    if let Some(windows) = std::env::var_os("WINDIR") {
                        command.env("QT_QPA_FONTDIR", PathBuf::from(windows).join("Fonts"));
                    }
                }
                let output = command.output().expect("run Qt native-context test");
                assert!(
                    output.status.success(),
                    "native QVariant context and mouse navigation failed:\n{}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
    std::fs::remove_dir_all(&scratch)
        .unwrap_or_else(|error| panic!("remove test artifacts: {error}"));
}
