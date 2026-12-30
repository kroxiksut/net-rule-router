#!/usr/bin/env bash
# Linux counterpart of check.ps1: same gates, same order.
#
# Difference from check.ps1: PowerShell's $ErrorActionPreference turns a
# native tool's stderr output into a terminating error, so check.ps1 has to
# demote it around every call. Bash only reacts to exit codes, so no
# equivalent wrapper is needed here.
#
# Usage:
#   ./scripts/check.sh
#   ./scripts/check.sh --require-cargo-deny
#   ./scripts/check.sh --comment-hygiene-only
#   ./scripts/check.sh --qmllint-only
#   ./scripts/check.sh --require-qmllint    (CI: a runner without qmllint fails)
#   ./scripts/check.sh --fuzz [seconds]     (opt-in: every fuzz target, 60 s each by default)
#   ./scripts/check.sh --include-privileged (opt-in, VM/test machine only: also runs the
#                                            `#[ignore]` tests that need root and edit the
#                                            route table and nftables; uses sudo when not root;
#                                            never part of the default gate or public CI)

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"

require_cargo_deny=0
comment_hygiene_only=0
require_qmllint=0
qmllint_only=0
fuzz_seconds=0
include_privileged=0
while [ "$#" -gt 0 ]; do
  arg="$1"
  shift
  case "$arg" in
    --require-cargo-deny) require_cargo_deny=1 ;;
    --comment-hygiene-only) comment_hygiene_only=1 ;;
    --require-qmllint) require_qmllint=1 ;;
    --qmllint-only) qmllint_only=1 ;;
    --include-privileged) include_privileged=1 ;;
    --fuzz)
      # The optional duration is the next argument when it is a whole number.
      fuzz_seconds=60
      if [ "$#" -gt 0 ] && [[ "$1" =~ ^[0-9]+$ ]]; then
        fuzz_seconds="$1"
        shift
      fi
      ;;
    *)
      echo "unknown argument: $arg (expected --require-cargo-deny, --comment-hygiene-only, --require-qmllint, --qmllint-only, --include-privileged or --fuzz [seconds])" >&2
      exit 2
      ;;
  esac
done

cyan() { printf '\033[36m%s\033[0m\n' "$1"; }
green() { printf '\033[32m%s\033[0m\n' "$1"; }
yellow() { printf '\033[33m%s\033[0m\n' "$1" >&2; }

# Source must not carry task tracking: the repository is public, and block,
# phase and ticket numbers or dates mean nothing to its readers. What counts as
# a marker lives in lib/comment-hygiene.rules, shared with check.ps1; the
# scanner runs over what git would publish (tracked plus unignored files).
hygiene_rules="$script_dir/lib/comment-hygiene.rules"
hygiene_fixture="$script_dir/tests/comment-hygiene"

# Paths on stdin (NUL-separated, relative to $1); prints `path:line<TAB>text`.
scan_hygiene() {
  perl "$script_dir/lib/comment-hygiene.pl" "$hygiene_rules" "$1"
}

# The gate first proves it still sees what it is meant to see: a pattern edit
# that blinds it fails here instead of passing the whole tree silently.
check_comment_hygiene_self_test() {
  local got expected
  got="$(cd "$hygiene_fixture" && find . -type f ! -name expected.txt -printf '%P\0' |
    scan_hygiene "$hygiene_fixture" | cut -f1 | LC_ALL=C sort)"
  expected="$(tr -d '\r' <"$hygiene_fixture/expected.txt" | LC_ALL=C sort)"
  if [ "$got" != "$expected" ]; then
    diff <(printf '%s\n' "$expected") <(printf '%s\n' "$got") >&2 || true
    echo "comment hygiene self-test failed: the scanner no longer matches $hygiene_fixture/expected.txt." >&2
    return 1
  fi
}

check_comment_hygiene() {
  check_comment_hygiene_self_test
  local report total o
  report="$(git -C "$repo_root" ls-files -z --cached --others --exclude-standard |
    scan_hygiene "$repo_root")"
  [ -z "$report" ] && return 0
  total="$(printf '%s\n' "$report" | wc -l)"
  while IFS= read -r o; do
    yellow "  ${o/$'\t'/: }"
  done < <(printf '%s\n' "$report" | head -n 20)
  if [ "$total" -gt 20 ]; then
    yellow "  ... and $((total - 20)) more"
  fi
  echo "comment hygiene failed: $total line(s) or file name(s) carry task references or dates." >&2
  return 1
}

# Nothing compiles QML, so a syntax error that keeps the main window from
# loading passes every Rust gate. The verdict is a warning with id `syntax` in
# qmllint's JSON: the text form is untagged before Qt 6.9. Its ordinary
# warnings (unresolved imports, unqualified access) are not a verdict.
qmllint_fixture="$script_dir/tests/qmllint"

find_qmllint() {
  local entries=() entry candidate newest
  IFS=':' read -ra entries <<<"${CMAKE_PREFIX_PATH:-}"
  for entry in ${entries[@]+"${entries[@]}"}; do
    # Either the kit or its lib/cmake, as the Qt host's build takes it.
    entry="${entry%/}"
    entry="${entry%/lib/cmake}"
    if [ -n "$entry" ] && [ -x "$entry/bin/qmllint" ]; then
      printf '%s\n' "$entry/bin/qmllint"
      return 0
    fi
  done
  # The Qt online installer's place, newest version first; then the
  # distribution's Qt 6 (Debian/Ubuntu, then lib64 distributions), then PATH.
  newest="$(printf '%s\n' "${HOME:-}"/Qt/[0-9]*.[0-9]*.[0-9]*/gcc_*/bin/qmllint | sort -V | tail -n 1)"
  for candidate in "$newest" /usr/lib/qt6/bin/qmllint /usr/lib64/qt6/bin/qmllint \
    "$(command -v qmllint6 || true)" "$(command -v qmllint-qt6 || true)" "$(command -v qmllint || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# Runs qmllint $2 from directory $1 over the remaining arguments; leaves its
# combined output in qmllint_out, its exit code in qmllint_status, the number
# of syntax errors in qmllint_syntax_count (empty without a JSON report) and
# one "file:line:column: message" per error in qmllint_syntax.
run_qmllint() {
  local dir="$1" tool="$2" report
  shift 2
  qmllint_status=0
  qmllint_out="$(cd "$dir" && "$tool" --json - "$@" 2>&1)" || qmllint_status=$?
  qmllint_syntax_count=""
  qmllint_syntax=""
  report="$(grep -F '{"files"' <<<"$qmllint_out" | tail -n 1 || true)"
  [ -n "$report" ] || return 0
  qmllint_syntax_count="$( (grep -oF '"id":"syntax"' <<<"$report" || true) | wc -l | tr -d ' ')"
  # QJsonObject sorts keys, so a warning reads column, id, length, line,
  # message; the count above stays the verdict if a Qt adds a key in between.
  qmllint_syntax="$(awk '{ gsub(/\{"filename":/, "\n&"); print }' <<<"$report" |
    while IFS= read -r chunk; do
      name="$(grep -oE '^\{"filename":"([^"\\]|\\.)*"' <<<"$chunk" | sed 's/^{"filename":"//; s/"$//' || true)"
      grep -oE '"column":[0-9]+,"id":"syntax","length":[0-9]+,"line":[0-9]+,"message":"([^"\\]|\\.)*"' <<<"$chunk" |
        sed -E 's/^"column":([0-9]+),"id":"syntax","length":[0-9]+,"line":([0-9]+),"message":"(.*)"$/\2:\1: \3/' |
        while IFS= read -r where; do printf '%s:%s\n' "$name" "$where"; done
    done || true)"
}

check_qmllint() {
  local tool o total path
  if ! tool="$(find_qmllint)"; then
    local message='qmllint not found (CMAKE_PREFIX_PATH, ~/Qt/<version>/gcc_*/bin, /usr/lib/qt6/bin, PATH): QML is NOT checked by this run.'
    if [ "$require_qmllint" -eq 1 ]; then
      echo "$message" >&2
      return 1
    fi
    yellow "[check] $message"
    return 0
  fi

  # The gate first proves it still sees a syntax error: a qmllint that stops
  # reporting them would otherwise pass every file silently.
  run_qmllint "$qmllint_fixture" "$tool" broken.qml
  if [ "${qmllint_syntax_count:-0}" -eq 0 ]; then
    while IFS= read -r o; do
      yellow "  $o"
    done < <(printf '%s\n' "$qmllint_out" | tail -n 20)
    echo "qmllint self-test failed: '$tool' reports no syntax error for $qmllint_fixture/broken.qml." >&2
    return 1
  fi

  # Every QML file git would publish, wherever it lives; the fixture is not one.
  local files=()
  while IFS= read -r -d '' path; do
    case "$path" in
      scripts/tests/qmllint/*) continue ;;
      *.qml) ;;
      *) continue ;;
    esac
    if [ -f "$repo_root/$path" ]; then
      files+=("$path")
    fi
  done < <(git -C "$repo_root" ls-files -z --cached --others --exclude-standard)
  if [ "${#files[@]}" -eq 0 ]; then
    echo "qmllint: git lists no .qml file, so the scan would check nothing." >&2
    return 1
  fi

  cyan "[check] qmllint: $tool over ${#files[@]} file(s)"
  run_qmllint "$repo_root" "$tool" "${files[@]}"
  if [ -z "$qmllint_syntax_count" ]; then
    while IFS= read -r o; do
      yellow "  $o"
    done < <(printf '%s\n' "$qmllint_out" | tail -n 20)
    echo "qmllint printed no JSON report (exit code $qmllint_status)." >&2
    return 1
  fi
  total="$qmllint_syntax_count"
  if [ "$total" -gt 0 ]; then
    while IFS= read -r o; do
      yellow "  $o"
    done < <(printf '%s\n' "$qmllint_syntax" | head -n 20)
    if [ "$total" -gt 20 ]; then
      yellow "  ... and $((total - 20)) more"
    fi
    echo "qmllint: $total syntax error(s); a QML file with one does not load." >&2
    return 1
  fi
  if [ "$qmllint_status" -ne 0 ]; then
    while IFS= read -r o; do
      yellow "  $o"
    done < <(printf '%s\n' "$qmllint_out" | tail -n 20)
    echo "qmllint failed with exit code $qmllint_status." >&2
    return 1
  fi
}

if [ "$qmllint_only" -eq 1 ]; then
  check_qmllint
  green "[check] qmllint only: passed"
  exit 0
fi

cyan "[check] NetRuleRouter workspace quality baseline"

cyan "[check] sync duplicates"
# Through `bash`, like CI invokes this script: a copy that lost its executable
# bit (an archive, a Windows checkout) still runs.
bash "$script_dir/clean-sync-duplicates.sh" --self-test
bash "$script_dir/clean-sync-duplicates.sh"

cyan "[check] comment hygiene and public-docs terms"
# A word repeated back to back in a comment. Eight of these shipped at once when
# a blind find-and-replace put a replacement word into sentences that already
# carried it, and the gate above had no reason to look: nothing about them is a
# task reference or a date. `(?!-)` spares the legitimate case where the repeat
# starts a hyphenated word.
check_doubled_words() {
  local roots=()
  local d
  for d in apps core shared scripts; do
    [ -d "$repo_root/$d" ] && roots+=("$repo_root/$d")
  done
  [ "${#roots[@]}" -eq 0 ] && return 0

  local offences=() total=0
  local hit file rest line_no content prefix after

  while IFS= read -r hit; do
    file="${hit%%:*}"
    rest="${hit#*:}"
    line_no="${rest%%:*}"
    content="${rest#*:}"

    case "$file" in
      *.sh|*.ps1) prefix='#' ;;
      *) prefix='//' ;;
    esac
    case "$content" in
      *"$prefix"*) after="${content#*"$prefix"}" ;;
      *) continue ;;
    esac

    grep -qP '\b([A-Za-z]{3,})\s+\1\b(?!-)' <<<"$after" || continue

    total=$((total + 1))
    if [ "$total" -le 20 ]; then
      offences+=("$file:$line_no: $content")
    fi
  done < <(grep -RnP \
    --include='*.rs' --include='*.qml' --include='*.cpp' --include='*.h' \
    --include='*.js' --include='*.ps1' --include='*.sh' \
    -e '\b([A-Za-z]{3,})\s+\1\b(?!-)' "${roots[@]}" 2>/dev/null | grep -v '/target/')

  if [ "$total" -gt 0 ]; then
    local o
    for o in "${offences[@]}"; do
      yellow "  $o"
    done
    if [ "$total" -gt 20 ]; then
      yellow "  ... and $((total - 20)) more"
    fi
    echo "doubled words: $total comment(s) repeat a word." >&2
    return 1
  fi
  return 0
}

# Public documentation names benefits, never internal mechanisms or private
# documents. The terms live in lib/public-docs-terms.rules, shared with
# check.ps1; code is not scanned, the slugs are legal there.
check_public_docs_terms() {
  local rules="$script_dir/lib/public-docs-terms.rules"
  local patterns=() line pat sample
  while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in '' | '#'*) continue ;; esac
    pat="${line%%$'\t'*}"
    sample="${line#*$'\t'}"
    if ! grep -qiP -e "$pat" <<<"$sample"; then
      echo "public docs gate self-test failed: '$pat' no longer matches its sample." >&2
      return 1
    fi
    patterns+=("$pat")
  done <"$rules"
  [ "${#patterns[@]}" -eq 0 ] && { echo "public docs gate: $rules holds no patterns." >&2; return 1; }

  local joined="" p
  for p in "${patterns[@]}"; do joined="${joined:+$joined|}$p"; done

  local scope='^((README|ROADMAP)[^/]*\.md|CONTRIBUTING\.md|SECURITY\.md|STRUCTURE\.md|(.*/)?AGENTS\.md|docs/.*\.md)$'
  local report
  report="$(git -C "$repo_root" ls-files -z --cached --others --exclude-standard |
    { grep -zE "$scope" || true; } |
    (cd "$repo_root" && xargs -0 -r grep -nIiP -e "$joined" || true))"
  [ -z "$report" ] && return 0
  local total o
  total="$(printf '%s\n' "$report" | wc -l)"
  while IFS= read -r o; do
    yellow "  $o"
  done < <(printf '%s\n' "$report" | head -n 20)
  if [ "$total" -gt 20 ]; then
    yellow "  ... and $((total - 20)) more"
  fi
  echo "public docs: $total line(s) name an internal mechanism or a private document." >&2
  return 1
}

# Containing a panic on foreign bytes (catch_unwind on every parser path, the
# DNS restore in Drop) works only while panics unwind: under `abort` one bad
# packet stops the service. Cargo takes profiles from the workspace root alone,
# but a config file or the environment can force the strategy as well.
find_panic_abort() {
  local path
  for path in "$@"; do
    [ -f "$path" ] || continue
    sed -E 's/(^|[[:space:]])#.*$//' "$path" |
      { grep -nP 'panic\s*=\s*["\x27]?abort\b' || true; } |
      sed "s|^|$path:|"
  done
}

check_panic_strategy() {
  local fixture="$script_dir/tests/panic-strategy" probe offences
  probe="$(find_panic_abort "$fixture/Cargo.toml.fixture" "$fixture/config.toml.fixture")"
  if [ "$(printf '%s' "$probe" | grep -c '')" -ne 3 ]; then
    [ -n "$probe" ] && yellow "$probe"
    echo "panic strategy self-test failed: expected 3 findings in $fixture." >&2
    return 1
  fi

  offences="$(
    find_panic_abort "$repo_root/Cargo.toml" "$repo_root/.cargo/config.toml" "$repo_root/.cargo/config"
    env | { grep -E '^(RUSTFLAGS|CARGO_[A-Z0-9_]*RUSTFLAGS)=' || true; } |
      { grep -P 'panic\s*=\s*["\x27]?abort\b' || true; } | sed 's/^/environment: /'
    env | { grep -E '^CARGO_PROFILE_[A-Z0-9_]+_PANIC=[[:space:]]*abort[[:space:]]*$' || true; } |
      sed 's/^/environment: /'
  )"
  [ -z "$offences" ] && return 0
  yellow "$offences"
  echo "panic strategy: settings make panics abort; the service relies on unwinding." >&2
  return 1
}

check_comment_hygiene
check_doubled_words
check_public_docs_terms
cyan "[check] panic strategy: panics unwind"
check_panic_strategy
cyan "[check] maintainer scripts: an upgrade brings a failed unit back"
sh "$script_dir/tests/maintainer/run.sh"
# Otherwise a broken guard is found only by the tag it refuses.
cyan "[check] release guard: a wrong tag, agreement date or red CI is refused"
bash "$script_dir/tests/release-guard/run.sh" >/dev/null

if [ "$comment_hygiene_only" -eq 1 ]; then
  green "[check] comment hygiene only: passed"
  exit 0
fi

if [ ! -f "$script_dir/tests/test_nrr_ctl_acceptance.py" ]; then
  echo "The nrr-ctl acceptance guard tests are missing." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required for the nrr-ctl acceptance guard tests." >&2
  exit 1
fi
cyan "[check] nrr-ctl acceptance guards"
python3 -B -m unittest discover -s "$script_dir/tests" -p test_nrr_ctl_acceptance.py

cyan "[check] qmllint: no QML syntax errors"
check_qmllint

# Invoked as `cargo-fmt`, not `cargo fmt`: a user-level cargo alias named
# `fmt` shadows the subcommand and makes cargo emit a warning on stderr,
# which this gate would otherwise mistake for a failure.
if ! command -v cargo-fmt >/dev/null 2>&1; then
  echo "cargo-fmt is not installed. Install it with \`rustup component add rustfmt\`." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required to enumerate Cargo workspace members for formatting." >&2
  exit 1
fi
# The Qt host is built by `nrr-qt-host`'s build script through CMake. On a
# machine without Qt — a CI runner, or the WSL environment the Linux port is
# developed in — that script aborts and takes the whole gate with it, including
# the crates that have nothing to do with the GUI. Skipping it there is what
# makes this script runnable on Linux at all; the switch is the one the build
# script already honours. Announced, never silent: a gate that quietly covers
# less than it claims is worse than one that refuses to run.
if [ -z "${NRR_SKIP_QT_HOST:-}" ] && ! command -v cmake >/dev/null 2>&1; then
  yellow "[check] cmake not found — setting NRR_SKIP_QT_HOST=1; the Qt host is NOT built or checked by this run."
  export NRR_SKIP_QT_HOST=1
fi

workspace_metadata="$(cargo metadata --format-version 1 --no-deps)"
mapfile -t format_packages < <(python3 -c 'import json,sys; data=json.load(sys.stdin); members=set(data["workspace_members"]); print("\n".join(sorted(package["name"] for package in data["packages"] if package["id"] in members)))' <<<"$workspace_metadata")
if [ "${#format_packages[@]}" -eq 0 ]; then
  echo "Cargo metadata returned no workspace packages to format." >&2
  exit 1
fi
format_failures=()
for package in "${format_packages[@]}"; do
  cyan "[check] format ${package}: cargo-fmt --package ${package} -- --check"
  if ! cargo-fmt --package "$package" -- --check; then
    format_failures+=("$package")
  fi
done
if [ "${#format_failures[@]}" -ne 0 ]; then
  printf 'Formatting failed for: %s\n' "${format_failures[*]}" >&2
  exit 1
fi

cyan "[check] clippy: cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

# Tests get a temp directory of their own, removed however the run ends, so
# nothing a test fails to clean up stays in /tmp.
test_tmp="$(mktemp -d "${TMPDIR:-/tmp}/nrr-gate.XXXXXX")"
trap 'rm -rf "$test_tmp"' EXIT
# nextest runs the suite about twice as fast and ends a hung test
# (.config/nextest.toml); it skips doctests, which run after it.
if cargo nextest --version >/dev/null 2>&1; then
  cyan "[check] tests: cargo nextest run --workspace, then cargo test --workspace --doc"
  TMPDIR="$test_tmp" cargo nextest run --workspace
  TMPDIR="$test_tmp" cargo test --workspace --doc
else
  cyan "[check] tests: cargo test --workspace (cargo-nextest not installed; scripts/bootstrap.sh installs it)"
  TMPDIR="$test_tmp" cargo test --workspace
fi

if [ "$include_privileged" -eq 1 ]; then
  cyan "[check] privileged tests: cargo test -p nrr-platform-linux -p nrr-service-runtime -- --ignored"
  # One thread: these tests share the machine-wide route table and nftables.
  # Already built above, so root only runs them; PATH is passed on because sudo resets it.
  # Route lookups and managed nftables readback require a private namespace.
  privileged=(cargo test -p nrr-platform-linux -p nrr-service-runtime -- --ignored --test-threads=1
    --skip live_destination_lookup_matches_kernel_route
    --skip live_principal_lookup_matches_kernel_route_for_requested_uid
    --skip managed_policy_readback_compares_actual_owners_in_the_kernel)
  if [ "$(id -u)" -eq 0 ]; then
    TMPDIR="$test_tmp" "${privileged[@]}"
  else
    sudo -E env "PATH=$PATH" "TMPDIR=$test_tmp" "${privileged[@]}"
  fi
  bash "$script_dir/test-linux-route-lookup.sh"
fi

if ! command -v cargo-deny >/dev/null 2>&1; then
  message='cargo-deny is not installed. Install it with `cargo install --locked cargo-deny` to enable dependency/license checks.'
  if [ "$require_cargo_deny" -eq 1 ]; then
    echo "$message" >&2
    exit 1
  fi
  yellow "$message"
else
  local_cargo_home="$repo_root/.cargo-home"
  mkdir -p "$local_cargo_home"

  advisory_root="$local_cargo_home/advisory-dbs"
  if [ -d "$advisory_root" ]; then
    find "$advisory_root" -mindepth 1 -maxdepth 1 -type d -name 'advisory-db-*' -print0 |
      while IFS= read -r -d '' stale; do
        yellow "Refreshing advisory cache: $stale"
        rm -rf "$stale"
      done
  fi

  cyan "[check] cargo-deny: cargo-deny check advisories licenses bans sources"
  # CARGO_HOME is scoped to this subshell only, so the caller's environment
  # is untouched regardless of how cargo-deny exits.
  (
    export CARGO_HOME="$local_cargo_home"
    cargo-deny check advisories licenses bans sources
  )
fi

# A parser API change must not break a fuzz target unnoticed until the next
# soak. Compile only, never run, and only where nightly is already present.
if rustup run nightly cargo --version >/dev/null 2>&1; then
  cyan "[check] fuzz targets compile: cargo +nightly check --manifest-path fuzz/Cargo.toml --bins"
  cargo +nightly check --manifest-path "$repo_root/fuzz/Cargo.toml" --bins
else
  yellow "[check] nightly toolchain absent: fuzz targets not compiled"
fi

# Opt-in: the parsers of bytes another party shapes, each under libFuzzer for
# a fixed time. Nightly-only and slow, so it is a pre-release soak, not a
# per-commit gate; scripts/fuzz.sh is the whole of it.
if [ "$fuzz_seconds" -gt 0 ]; then
  cyan "[check] fuzz: scripts/fuzz.sh --seconds $fuzz_seconds"
  bash "$script_dir/fuzz.sh" --seconds "$fuzz_seconds"
fi

green "[check] quality baseline completed successfully"
