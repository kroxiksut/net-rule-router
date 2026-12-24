#![allow(clippy::expect_used)]

//! The ignored-test batch must not run lab-only WFP experiments on a CI runner
//! or a test laptop, while ordinary privileged tests must remain selected.

use std::path::Path;
use yaml_rust2::YamlLoader;

fn repo_file(path: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .expect("repository file")
}

fn workflow_command() -> String {
    let text = repo_file(".github/workflows/windows-quality.yml");
    let docs = YamlLoader::load_from_str(&text).expect("valid workflow YAML");
    docs[0]["jobs"]["privileged"]["steps"]
        .as_vec()
        .expect("privileged steps")
        .iter()
        .find(|step| step["name"].as_str() == Some("Run privileged tests"))
        .and_then(|step| step["run"].as_str())
        .expect("privileged test command")
        .to_owned()
}

fn local_command() -> String {
    repo_file("scripts/check.ps1")
        .lines()
        .find(|line| {
            line.trim_start()
                .starts_with("Invoke-CargoStep 'privileged tests'")
        })
        .expect("local privileged test command")
        .to_owned()
}

fn assert_selection(command: &str, allowed_skips: &[&str]) {
    // Both commands currently contain only literal arguments. Treat punctuation
    // as separators to read Bash and PowerShell forms in the same way.
    let tokens: Vec<&str> = command
        .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | '(' | ')'))
        .filter(|s| !s.is_empty())
        .collect();
    assert!(tokens.contains(&"nrr-platform-windows"));
    assert!(tokens.contains(&"nrr-service-runtime"));
    let separator = tokens
        .iter()
        .position(|token| *token == "--")
        .expect("libtest arguments");
    let args = &tokens[separator + 1..];
    assert!(args.contains(&"--ignored"));
    let mut skipped = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index] {
            "--ignored" | "--test-threads=1" => index += 1,
            "--skip" => {
                let pattern = *args.get(index + 1).expect("skip requires a name");
                assert!(
                    allowed_skips.contains(&pattern),
                    "unexpected skip: {pattern}"
                );
                skipped.push(pattern);
                index += 2;
            }
            other => panic!("unexpected libtest filter or option: {other}"),
        }
    }
    let is_skipped = |name: &str| skipped.iter().any(|pattern| name.contains(pattern));
    for experiment in [
        "transition_guard_experiment_live_roundtrip",
        "transition_guard_experiment_live_recover",
    ] {
        assert!(
            is_skipped(experiment),
            "lab-only experiment would run: {experiment}"
        );
    }
    for ordinary in [
        "complete_enumeration_reads_all_live_layers_without_changes",
        "add_enumerate_delete_round_trip_on_windows",
    ] {
        assert!(
            !is_skipped(ordinary),
            "ordinary privileged test would be skipped: {ordinary}"
        );
    }
}

#[test]
fn ci_privileged_batch_excludes_lab_experiments_but_keeps_wfp_checks() {
    assert_selection(
        &workflow_command(),
        &[
            "a_hop_limit_of_one_is_answered_by_the_first_router",
            "the_pump_cost_at_scale",
            "a_failed_replacement_keeps_the_previous_block_on_real_wfp",
            "the_live_unbound_route_matches_lab_tcp_connections",
            "transition_guard_experiment_live_",
        ],
    );
}

#[test]
fn local_privileged_batch_excludes_lab_experiments_but_keeps_wfp_checks() {
    assert_selection(&local_command(), &["transition_guard_experiment_live_"]);
}
