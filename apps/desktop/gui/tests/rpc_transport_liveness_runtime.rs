use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn long_rpc_liveness_tracks_registration_response_and_timeout() {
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
            "Qt runtime tests require qmltestrunner"
        );
        eprintln!("Qt SDK absent: skipping RPC liveness test");
        return;
    };
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/qml/tst_rpc_transport_liveness.qml");
    let mut child = Command::new(runner)
        .env("QT_QUICK_CONTROLS_STYLE", "Basic")
        .args(["-platform", "offscreen", "-input"])
        .arg(fixture)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|error| panic!("start Qt liveness test: {error}"));
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child
            .try_wait()
            .unwrap_or_else(|error| panic!("wait for Qt test: {error}"))
        {
            assert!(status.success(), "Qt liveness test failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("Qt liveness test timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
