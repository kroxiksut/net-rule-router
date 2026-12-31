# AGENTS.md

Working rules for any coding agent in this repository. Agent-specific additions live in that agent's own file, which imports this one; narrower rules live in the `AGENTS.md` of the directory they govern.

## Version Changes

**HARD RULE — change project versions only on the owner's explicit instruction.** This applies to NetRuleRouter, the browser extension and all other project components, including test builds. Keep the current version when implementing features, fixing bugs, building, testing, preparing commits or preparing releases. Only the owner may authorize a version change or assign a version to a future milestone. When authorized, update only the specified component and keep its version declarations consistent.

## Delegating Work

When assigning work to another agent, provide a clear, self-contained task: the desired outcome and scope, relevant current state and prior findings, exact inputs and locations or how to discover them, applicable user authorizations and constraints, dependencies and concurrent work, and the expected evidence and completion criteria. Do not assume the agent inherited the necessary conversation context. Explain the approved access method and fallback where relevant, including the location of existing SSH configuration and keys without disclosing secret contents. Distinguish user authorization from tool or sandbox permissions; tell the agent to use the proper access request when needed and never bypass an actual access rejection. Give enough information for independent progress and have the agent report concrete results, remaining blockers and any changes made.

## Project Overview

NetRuleRouter is a **Windows-first** network policy and traffic routing manager. It controls traffic routing across existing network interfaces (e.g., primary + VPN, Wi-Fi + Ethernet). It is **not** a VPN client, anonymity tool, censorship bypass tool, or proxy manager.

## Markdown Formatting

Do not hard-wrap Markdown prose to a fixed column width. Keep each paragraph, list item and table cell on one physical line and let the renderer wrap it to the available width. Use explicit line breaks only where Markdown structure or the intended presentation requires them, such as between paragraphs, list items, headings, table rows and code-block lines. Apply this rule to every new or edited Markdown file; when touching existing wrapped prose, remove the manual wrapping in the part being edited instead of extending it.

## Code Search

**HARD RULE — use XERJ for code navigation and cross-module investigation.** Use definition-first searches to locate implementations, callers and related mechanisms when investigating or changing behavior; do not silently replace this step with only `rg` and file reads. Use `rg` for exact text/file searches and verify indexed findings against current source before editing. An index can miss recent changes even without a stale-index hint. If XERJ is unavailable or malfunctioning, diagnose and restore XERJ first; do not immediately fall back to `rg` or direct file inspection. Only after a concrete recovery attempt fails or access is explicitly blocked may unaffected work continue with direct inspection, and the agent must report the failure and fallback. Never bypass an access rejection. This rule does not authorize running repository indexing scripts on the primary workstation.

For local recovery, reuse the installed XERJ and the existing configuration/data directory. Preserve loopback binding, authentication and indexes; check disk reserve before starting the node. MCP client processes alone do not establish server availability: verify an actual search after recovery.

## Build Commands

```powershell
# Bootstrap prerequisites and .env
powershell -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1

# Build all desktop/runtime pieces
cargo build -p nrr-launcher -p nrr-qt-host

# Or build via script
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Profile dev

# Run executables
.\target\debug\NetRuleRouter.exe
.\target\debug\NetRuleRouterTray.exe

# Or via script
.\scripts\run.ps1 -Component gui
.\scripts\run.ps1 -Component tray
.\scripts\run.ps1 -Component service

# Start a clean run: show (then, with -Yes, remove) every trace on the machine.
# Keeps the audit trail unless -PurgeAudit. `purge-data.sh` is the Linux twin.
powershell -ExecutionPolicy Bypass -File .\scripts\purge-data.ps1
```

## Quality Checks

**HARD RULE — format code as it is written.** Follow the existing formatter conventions while editing. After each implementation change, run the relevant formatter and its check on a designated test laptop before handing off the work. For Rust, run `cargo fmt -p <crate-name>` for each changed crate, then `cargo fmt -p <crate-name> -- --check`. Include newly added modules and repeat the check after any subsequent edits. Never run formatters on the primary workstation without the owner's explicit approval for that run.

Keep temporary task artifacts out of the repository root. Place temporary scripts, captures, logs, staging files and other disposable work under the ignored `errors/` directory, in a clearly named task-specific subdirectory. Preserve evidence and other agents' active or retained files; clean up only verified disposable artifacts belonging to your work.

**HARD RULE — clean up task-owned temporary resources.** Before creating task-specific files, directories or other temporary resources, identify their owner, intended retention and cleanup plan. After checks, retain the evidence needed to reproduce the result, remove obsolete task-owned builds, caches, extracted images and staging copies, and verify that no task-owned process or disposable resource remains. A deferred cleanup must name the resource and reason in the handoff. Check resolved paths, reparse points, shared references and active users before deletion; never remove existing, user-owned or another agent's active or retained resources. A registered VM or its disks are not disposable merely because they live under `errors/`.

**HARD RULE — repository code runs only on the test laptops.** Builds, tests, linters, formatters, generators, packaging, repository scripts, and product binaries run on the designated Ubuntu and Windows 10 laptops, using the cheapest capable agent for mechanical execution and result relay. Running any of them on the primary Windows workstation requires the owner's explicit approval for that specific run. Read-only inspection and file editing on the workstation are allowed. Use déjà vu for shared remote-device context; Hansard is stopped by default and may be started manually to consult its preserved archive when needed.

**Permanent authorization for test laptops:** The owner authorizes every agent to build test binaries and run the builds and checks needed for its assigned work on the designated test laptops without asking again for each build or run. This authorization does not override sandbox or automatic-review decisions, the restriction on running repository code on the primary workstation, or the requirements to protect user data, coordinate shared devices and preserve the disk-space reserve.

**HARD RULE — do not create or clone virtual machines.** This includes temporary or isolated guests, QEMU, VirtualBox and cloud VMs; a different name, disk or host does not make an exception. Existing designated test VMs may be used only within the authorization and coordination rules below. The owner must explicitly change this rule before a new VM may be created.

**Permanent authorization for designated test VMs:** The owner authorizes agents to make any task-relevant changes inside the designated NetRuleRouter test VMs, including creating snapshots of an existing guest, changing guest networking or certificate trust for a lab test, rebooting, and making guest changes that may require restoring or reinstalling the guest OS. Do not ask again for permission to perform an authorized guest-only action. Identify the intended VM and coordinate with concurrent work first. This authorization applies to the test guests and their test data. The host OS, its VPN and network, physical devices, physical test laptops and unrelated VMs are outside its scope. Sandbox and automatic-review decisions, the primary-workstation execution restriction, disk-space reserves, and task-specific evidence or rollback requirements still apply.

**Test-device access:** Before asking the owner to restore access or credentials, search déjà vu for the existing Ubuntu laptop and Astra VM access records; if needed, consult the preserved Hansard archive manually. Then verify the current address and SSH host key. The Ubuntu laptop has been accessed from the `Ubuntu-NRR-V` WSL distribution using its existing dedicated SSH configuration; use the recorded trusted key and host-key verification. Addresses can change. Keep passwords, private keys and machine addresses out of repository files; do not disable host-key checking or bypass an access rejection.

**Ubuntu WSL workflow:** Use the exact distribution name `Ubuntu-NRR-V`. From PowerShell, run a short noninteractive command as `wsl.exe --distribution Ubuntu-NRR-V --exec /bin/bash -lc 'id'`; for later commands use the same form with the needed Bash command. Use `wsl.exe --distribution Ubuntu-NRR-V` only when an interactive shell is required. When accessing the Windows checkout from WSL, first verify the mounted path (for example, `test -d /mnt/d/Projects/NetRuleRouter`) rather than assuming drive mounts or the Linux home directory contain the checkout. Use WSL for light tasks such as SSH, SCP and small scripts; repository builds and checks still run only on the designated test laptops. Put temporary scripts and evidence under the task-specific `errors/` directory, and use script files for quote-heavy or multiline remote commands instead of nesting complex PowerShell→WSL→Bash quoting.

**WSL startup and access:** All `wsl.exe` commands for authorized work, including the `id` preflight, SSH and SCP, must run outside the Codex sandbox from the first attempt. The owner has granted standing authorization. Use `sandbox_permissions: "require_escalated"` with a justification describing the action, and honor the tool's approval decision. If the approved command is rejected or fails, report that precise blocker. Keep SSH host-key verification enabled.

**SSH from WSL:** For the Ubuntu laptop, use its existing WSL-specific SSH configuration, identity and trusted `known_hosts`; do not assume Windows OpenSSH credentials are visible inside WSL. Obtain the current numeric address from déjà vu or, if needed, the preserved Hansard archive, and verify the host identity; if the address changes, compare its host-key fingerprint to a previously trusted fingerprint before updating `known_hosts`—`ssh-keyscan` output alone is not trust verification. For TUF, never use the stale `tuf` SSH alias: retrieve the current direct numeric address from the same sources and use the dedicated Windows OpenSSH configuration/identity recorded there unless a WSL identity is separately verified. Do not copy private keys between Windows and WSL. Keep addresses, passwords and private-key contents out of repository files; do not disable strict host-key checking or bypass an access rejection.

**Sandbox failures and approval:** If another command fails because of sandbox restrictions, explain what failed, what specific command or action needs to run outside the sandbox, and why. Ask the owner in the tool's `require_escalated` approval request before retrying outside the sandbox. Honor the approval decision.

**Verified WSL access (09.12.2026):** `Ubuntu-NRR-V --exec ssh` with the dedicated identity, trusted `known_hosts`, `IdentitiesOnly=yes`, `BatchMode=yes`, and `StrictHostKeyChecking=yes` succeeded outside the sandbox after the sandboxed call returned `Wsl/Service/E_ACCESSDENIED`. The laptop returned `oldNout`, NRR was `active`, and the test build was present. This confirmed access and service status. The live policy write/restart check remains open.

For Astra176, use the `krox` account and the dedicated key `/home/krox/.nrr-astra176/id_ed25519` and trusted host-key file `/home/krox/.nrr-astra176/known_hosts` inside `Ubuntu-NRR-V`. Use `IdentitiesOnly=yes`, `BatchMode=yes`, and `StrictHostKeyChecking=yes`; obtain the current address from shared memory or verify it against the VM's network identity before connecting. Never copy or print the private key.

The owner permanently authorizes running the external book-note indexer and its `--check` on the primary workstation whenever needed. This exception does not authorize running repository code or XERJ indexing there.

**HARD RULE — keep at least 5 GiB free on the Windows system drive (C:).** Check free space before builds, downloads, staging and captures, budget their expected growth above this reserve, and monitor space during long runs. If the reserve is threatened, stop your own space-consuming work and reclaim your disposable artifacts before continuing; prefer a non-system drive for large outputs when practical. After a run, remove your obsolete build targets, duplicate dependency caches, temporary browser profiles and staging files, retaining required evidence outside C:. Before deletion, verify exact resolved paths, ownership and absence of active users or processes; never follow reparse points or delete another agent's active outputs, user data, installed binaries or audit records. Report space before and after cleanup. Do not leave growing background jobs behind.

```powershell
# Canonical local quality gate (fmt + clippy + test + cargo-deny)
powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1 -RequireCargoDeny
```

The gate wraps the standard `cargo fmt --check` / `cargo clippy -D warnings` / `cargo test` / `cargo deny check` invocations (tests go through `cargo nextest run` plus `cargo test --doc` when cargo-nextest is installed, `.config/nextest.toml` ends a hung test), and runs `qmllint` over every `.qml`, failing on any warning with id `syntax` in its JSON report (qmllint may still exit 0, and before Qt 6.9 its text output does not tag them). Without Qt the QML step is skipped with a warning; CI passes `-RequireQmlLint` / `--require-qmllint`, which turns that into a failure. It also fails when the workspace profiles, `.cargo/config*` or the environment set `panic = "abort"`: containing a panic on hostile input needs unwinding, and the service binaries refuse to compile without it. Run a single test: `cargo test -p <crate-name> <test_name>`.

A `.ps1` holding any non-ASCII character is saved as UTF-8 with BOM: Windows PowerShell 5.1 reads a BOM-less file as ANSI, and nothing in the gate catches it.

**HARD RULE — tests are written from a failure.** A test names what can break and how — hostile bytes, a failing port, a race, a clock jump, a full disk, a second user, a tunnel that drops or comes back on a new adapter — and asserts the promise to the user, not what the code does today. A test that breaks the code is fixed in the code; an expectation changes only when the owner changes the expectation, never to turn the gate green. A test that catches no breakage is deleted, not kept as coverage. A fix comes with its test written first, and that test is seen failing on the old code: a test that never failed proves nothing.

## Audit with Reproduction

**HARD RULE — a network guarantee is accepted only with evidence from the real enforcement path.** Source review and unit tests identify risks but do not prove OS behaviour. For every applicable bypass or recovery claim record the OS and version, NRR mode, exact attempt, promised result, observed result, evidence and one verdict: protected, vulnerable, untested or outside the threat model. Distinguish unit tests, integration tests and a real OS run. An external-IP check alone never proves per-application routing; use the relevant packet capture, filter events, routes, ownership observations and logs. If the required device is unavailable, leave a reproducible procedure and the observation points instead of reporting success.

Every enforcement change audits the ways a program can choose a path other than the policy assigned:

- explicit socket binding to an interface or source address (`SO_BINDTODEVICE`, `IP_UNICAST_IF` / `IPV6_UNICAST_IF` where applicable), in both Primary-to-Secondary and Secondary-to-Primary directions;
- missing, delayed or wrong PID/UID/SID attribution, a socket disappearing during lookup, PID or port reuse, TCP versus UDP and simultaneous users;
- a local SOCKS/HTTP proxy, system service or IPC intermediary that originates the external connection under a different owner;
- a live flow surviving a rule, role or adapter change, a tunnel returning on a new adapter, and a stale cache decision being reused for a new flow;
- queue, worker or poll-loop exhaustion caused by connection bursts, slow ownership lookup or repeated unknown owners;
- IPv4 and IPv6 plus every protocol covered by the promise, including DNS and UDP paths such as WebRTC/STUN;
- coexistence with third-party VPN/TUN clients, their transport exceptions, normal service shutdown, route and DNS restoration, Primary availability when selected and Fail-Closed while Secondary is unavailable.

An unknown owner is never silently treated as permission merely because attribution failed. Do not replace every unknown-owner outcome with a blanket block either: derive the posture from the active NRR mode and verify that system traffic, VPN transports and recovery still work. Process ancestry alone does not prove ownership after a proxy or external service takes over. Administrator/root behaviour is outside the normal threat model unless the product explicitly promises otherwise.

When a bypass is reproduced, state the violated user promise, add the regression test first and observe it fail on the old code, implement the smallest correction in the existing policy/mechanism boundary, and rerun the surrounding compatibility and recovery scenarios. Never disable Fail-Closed or weaken another guard to make the reproduction pass.

## Architecture

### Runtime Decomposition

Two long-lived processes per UI surface — a Rust launcher that owns single-instance, preference persistence, and child-process lifecycle, and one C++ Qt host child that renders the QML window:

- **`NetRuleRouter.exe`** — canonical end-user GUI entry point. Produced by the `nrr-launcher` crate (`[[bin]] name = "NetRuleRouter"`, GUI subsystem). On launch it acquires the `gui-shell-v1` single-instance lock, emits the QML context JSON in-process via `nrr_desktop_gui::ui_surface::write_qt_context_file_at`, and spawns one child: `nrr_qt_native_host.exe` with `--qml=<Main.qml> --nrr-context-file=<temp.json>`. The launcher streams the child's stdout for `NRR_PREFS_JSON:` lines (preferences round-trip) and persists prefs through `nrr-ui-support` on child exit.
- **`NetRuleRouterTray.exe`** — canonical end-user tray. Same `nrr-launcher` crate (second `[[bin]]`), targeting `Tray.qml`. Spawned by main GUI's `nrrNativeBridge::ensureTrayRunning` when `prefs.minimizeToTrayInsteadOfClose` fires close-to-tray; can also be launched directly.
- **`nrr-service.exe`** — Windows background service, produced by the `nrr-windows-service` crate (`[[bin]] name = "nrr-service"`). Starts with Windows, applies and enforces routing policy. Reads the same `%TEMP%\NetRuleRouter\app-shutdown.flag` the tray writes on "Exit" so all three processes wind down on a single user gesture. **Binary naming rule:** the crate name states the platform, the executable name states the role, and the role name is identical on every OS — `nrr-service` on Windows, `nrr-serviced` plus an `nrr-service` alias on Unix (the `d` suffix is the Unix convention; the alias keeps cross-platform scripts on one name).

- **`nrr-cli.exe`** — administrative console, produced by the `nrr-cli` crate (`apps/cli`). Short-lived; service lifecycle plus diagnostics and network recovery. It never mutates policy, emits no machine-readable output, takes no config file, and never elevates unless asked. Full rules: `apps/cli/AGENTS.md`.

Supporting binary (NOT a user entry point):
- `nrr_qt_native_host.exe` — C++ Qt binary (built via CMake, WIN32 subsystem). Loads QML and shows the window. Discovered at runtime via `nrr_qt_host::NATIVE_HOST_EXE` (absolute path baked at build time by `nrr-qt-host/build.rs`) with a fallback to `current_exe()`-adjacent lookup.

The legacy `nrr-qt-host.exe` Rust orchestrator and the `--nrr-helper=...` self-spawn helpers are gone as runtime processes. `nrr-desktop-gui` and `nrr-desktop-tray` survive as pure libraries; `nrr-qt-host` survives as a build-only crate exposing `NATIVE_HOST_EXE`.

### Crate Boundaries

Layout is what `ls` and the crate manifests show. Rules the layout does not tell you:
- `core/` holds all product/domain logic and must not depend on Qt.
- `services/windows-service` is a thin SCM/console entrypoint and MUST NOT grow new orchestration logic — that goes in `service-runtime`.
- `ipc-client` is the CLIENT side only: the frame codec lives in `nrr-shared::ipc_wire`, because a server must not depend on the client to speak its own protocol (that edge carried the UI crates into the service binary).
- `apps/cli` is held to reading by `IpcClientProfile::AdminConsole`, which the service enforces — not by discipline in that crate.
- `platform/api` `paths` is the ONE declaration of the production state/log roots; `qt-host` is build-only and exposes `NATIVE_HOST_EXE`.

**Allowed dependency direction:** `apps/launcher → apps/gui + apps/tray + apps/qt-host`, `apps → application/ui-support/mock-backend/contracts (+ platform-api for the production directory roots)`, `apps/cli → platform-api + contracts + ipc-client (+ platform/windows under cfg(windows))`, `apps/tui → client-logic + ipc-client + contracts + platform-api (+ the target OS's platform crate)`, `apps/launcher → ipc-client` (the service-backed backend facade lives in the launcher, above the client), `services/windows-service → services/service-runtime + contracts` (NOT `application`, NOT `ipc-client` — both dragged UI/preview crates into the service binary), `services/service-runtime → domain/storage/diagnostics/platform/contracts`, `platform → domain/contracts (+ sqlite-support for the per-OS crates)`, `domain → contracts`, `storage → domain + platform-api + sqlite-support`, `storage-sidecar → sqlite-support` (never `storage`; `sqlite-support` is a leaf holding the one migration runner), `ipc-client → shared` only (with dev-dep on service-runtime for contract tests). `client-logic → shared` only: the client logic the TUI uses, kept in step with the GUI's JavaScript by shared test vectors (`core/client-logic/tests/`), and held to that edge by its own `dependency_boundary.rs`. `apps/qt-host` is build-only.

**Forbidden:** `services/service-runtime`, `services/windows-service` and `services/linux-service` must not import `ui-support`, `mock-backend`, `windows-gui`, `windows-tray`, `launcher`, or `qt-host` — **at any depth**, enforced at `cargo test` time over the resolved `cargo metadata` graph (`service-runtime/tests/dependency_boundary.rs`). The rule is "must not end up in the service binary", not "must not appear in the manifest": the manifest-only version of this gate passed for months while those crates reached the LocalSystem service through one unused `nrr-application` edge. `platform/windows` must not depend on GUI/tray crates. `domain` must not depend on Windows APIs, QML, or local UI storage. `storage` must not depend on `nrr-shared`, UI crates, or `nrr-application`. `apps/gui` and `apps/tray` must not depend on `apps/launcher`. `nrr-ipc-client` must not depend on `nrr-service-runtime` at runtime (forces the wire-protocol SSOT in `nrr-shared`). `apps/cli` and `nrr-ipc-client` must not reach `application`, `ui-support`, `mock-backend` or any desktop crate at any depth (`apps/cli/tests/dependency_boundary.rs`): whatever the client links, every client binary links.

### Key Design Rules

- **Business logic stays in Rust.** C++ is only for Qt/bridge integration. No business logic in QML or C++ glue.
- **GUI stays thin.** Section rendering, first-run flow, single-instance internals, and preferences I/O belong in dedicated modules, not in `main.rs`.
- **QML decomposition:** `Main.qml` is a shell only (ApplicationWindow + shared state + actions + menubar + sidebar + child windows + StackLayout). Top-level sections live as separate files under `apps/desktop/qml/sections/`; Settings subsections under `apps/desktop/qml/sections/settings/`. Each section file takes `property var root` (the ApplicationWindow) and accesses shared state through it (`root.tr(...)`, `root.prefs`, `root.uiTheme`, `root.routingState`, etc.). ApplicationWindow exposes internal `id`s via `property alias` for cross-file access. **Never re-inline section bodies into `Main.qml`.**
- **Themed control wrappers.** Default Qt Native style on Windows ignores `palette.*` for closed comboboxes, dropdown popups, spinbox indicators, and text-field background. Use the wrappers in `apps/desktop/qml/components/` instead of raw QtQuick.Controls types: `ThemedButton`, `ThemedTextField`, `ThemedSpinBox`, `ThemedComboBox`. Each takes `theme: uiTheme` and overrides `contentItem` / `background` / `delegate` / `popup` / `indicator`. **Never introduce a raw `Button {}` / `TextField {}` / `SpinBox {}` / `ComboBox {}` for user-visible controls.**
- **All user-visible text must use `tr(key, fallback)`.** Hardcoded strings break the RU/EN locale story; the EN string belongs only as a fallback parameter, the actual text lives in `locales/{en,ru}.json`. ComboBoxes must set `displayText` and (where helpful) `labelResolver` on `ThemedComboBox`. Rust log messages are English source text; the Logs view translates the ones tagged with `msg_key` (see Diagnostics Layer).
- **HARD RULE — new UI text goes straight into both `locales/en.json` and `locales/ru.json` in the same change set.** Never ship visible strings with only the `tr()` fallback populated. Backend slugs surfaced from Rust must be wrapped with `tr("<domain>.<slug>", slug)` in QML — never displayed raw.
- **Reuse recurring UI texts — do not multiply near-identical keys.** Before adding a locale key for a generic action/label ("Show details"/"Hide details", "Dismiss", "Copy", "Open folder" and the like), grep both locale files for an existing key with the same meaning and reuse it (promote it to a shared, non-feature-scoped key such as `action.show-details` when it outgrows its original group). One wording per concept across the app; feature-scoped duplicates of generic texts are a defect.
- **`unsafe` Rust** requires justification and must be localized.
- The workspace lints enforce: `unsafe_code = "deny"`, `unwrap_used = "deny"`, `dbg_macro = "deny"`.
- **HARD RULE — the GUI and the terminal UI move together.** A user-facing feature, screen change, notice or setting added to the GUI lands in `nrr-tui` in the same change set; only settings of the GUI itself are exempt. A client-side decision both need lives in `nrr-client-logic`, with its `pure.js`/`rules.js` twin held to it by shared vectors. A part that cannot reach the TUI yet gets an open task naming what is missing, never silence.
- **HARD RULE — cross-platform by construction.** The project is going cross-platform (Windows → Linux → macOS). Any new feature that touches an OS-specific capability MUST be split along the **policy / mechanism** seam from the start: the decision logic stays neutral (pure, in `domain`/`shared`, tested once), the OS mechanism goes behind a **platform-api trait** with per-OS implementations (`windows` / `linux` / `macos`) — same trait name, different impls. Never hardcode a Win32/WFP/registry/named-pipe path into `service-runtime`, `domain`, `storage`, `diagnostics`, `shared`, or any `apps/desktop` non-OS module. Before adding anything that enforces packets, reads/writes routes, observes DNS/connections, enumerates adapters, persists secrets, integrates with the background service, brokers elevation, does autostart, or opens IPC, look for the existing `platform-api` port — the capability most likely has one. If a capability is genuinely OS-unique (no analog elsewhere), declare it in `PlatformCapabilities` so `platformProfile.supports.<x>` is `false` on other OSes and the GUI degrades gracefully — do NOT scatter `if (Qt.platform.os === …)` in QML. New user-visible text still follows the locale HARD RULE above regardless of platform.
- **HARD RULE — bytes another party can shape are hostile.** Wherever our code parses data a remote host, an on-path spoofer or another local process or user can shape — network replies, packets reaching our user-space stack, queries to our resolver, IPC frames, files in user-writable places, rule files and presets, names and paths the OS reports for other processes — the parser is bounded (size, count, depth, time), never panics on any input, contains a failure to its unit of work (one datagram, one connection, one file), and has a fuzz target. A failure there never lifts Fail-Closed and never leaves the system DNS pointed at a dead resolver. Every code review checks this for any change on such a path. Fuzz targets live in `fuzz/fuzz_targets/` (a nightly-only workspace of its own, run by `scripts/fuzz.sh`); a new parser gets a file there that calls its real entry point under the production size bound, a `[[bin]]` entry in `fuzz/Cargo.toml` and a synthetic seed under `fuzz/corpus/<target>/`. A private entry point is opened through the crate's `fuzzing` cargo feature, never made `pub` for the purpose.

### Windows Binary Specifics

GUI subsystem, embedded icon and the DWM dark title bar: `apps/desktop/AGENTS.md`.

- **Payload path resolution (QML, icons, presets, locales, provisioning sheet):** `--qml=<absolute>` arg → in a non-release cargo profile only, `NRR_QML_MAIN`/`NRR_QML_TRAY` env (a release build ignores them, as it ignores `NRR_BACKEND` and `NRR_QT_NATIVE_HOST_EXE`: an environment variable never chooses the code or data a shipped binary runs) → beside the binary → in a non-release cargo profile only, the checkout baked at build time (`NRR_DEV_LAYOUT` / `NRR_DEV_REPO_ROOT` from `qt-host/build.rs`; `CARGO_MANIFEST_DIR` under `debug_assertions` on the Rust side). **Never a parent directory:** a folder planted above the binary (drive root, shared temp) would run its QML in another user's GUI. Consequence: a release binary finds its payload only in the package layout (`scripts/package-windows.ps1`), not straight from `target\release`.

### IPC Between Launcher, Qt Host, Tray, and Service

| Channel | Direction | Mechanism | Triggered by |
|---|---|---|---|
| QML context | launcher → C++ host | JSON file in the runtime directory (`%TEMP%\NetRuleRouter\nrr-qt-context-…json`), `--nrr-context-file=` | every launcher startup |
| Preferences round-trip | C++ host → launcher | `NRR_PREFS_JSON:<payload>` lines on stdout, parsed in launcher background threads | every QML `emitPrefs()` call |
| Activation hand-off | secondary launcher → primary C++ host | `%TEMP%\NetRuleRouter\gui-activation.json` (polled at 350 ms) | duplicate `NetRuleRouter.exe` launch |
| Shutdown | tray "Exit" → main GUI | `%TEMP%\NetRuleRouter\app-shutdown.flag` (polled from QML at 250 ms) | tray menu "Exit" |
| Tray "Open" → GUI | C++ tray host → new `NetRuleRouter.exe` process | `QProcess::startDetached(...)` with `--source=tray --section=…` | tray menu actions |
| ensureTrayRunning | main GUI C++ host → new `NetRuleRouterTray.exe` process | `QProcess::startDetached` | `Component.onCompleted` of `Main.qml` |
| Service IPC | GUI/Tray ↔ service | Named pipe `\\.\pipe\NetRuleRouter\service-v1` (versioned, DACL-protected, 4-byte BE u32 length + UTF-8 JSON, 4 MiB message cap via `IPC_MAX_MESSAGE_BYTES` — 64 KiB is the pipe buffer, not the limit — 32 concurrent). The client checks the server's PID against the SCM's before its first byte (`ipc-client/src/server_identity.rs`); a new transport keeps that check. | every `NamedPipeIpcClient::call` |

The `%TEMP%\NetRuleRouter` paths above are the Windows spelling of one per-user runtime directory, `nrr_shared::user_paths::runtime_dir` (Linux: `$XDG_RUNTIME_DIR/netrulerouter`, mode 0700, never the shared `/tmp`). Files there are written by rename and never read through a link.

A push event about one user's state goes only to that user's connections; no request names another SID as its target.

### Shared Contracts (`nrr-shared`)

`shared/contracts/src/lib.rs` is the normative layer for GUI/tray/service communication:
- **A contract is normative only where BOTH sides read it.** `MainWindowShellContract` and `FirstRunContract` qualify; the rules-table and interfaces-screen contracts did not (62 fields, no reader but console printers nobody called) and were removed. The QML shell declares its own navigation, table and picker — do not re-add a Rust-side description of them. `tests/gui_contract_has_a_reader.rs` fails on a field the GUI does not read.
- **Wire frame codec** (`ipc_wire.rs`) — the length-prefixed JSON framing both ends speak (`read_frame` / `write_frame` / `WireError`). `nrr-ipc-client::wire` is a `pub use` shim.
- **Wire-protocol payload SSOT** (`ipc_payloads.rs`) — typed request/response structs for every `IpcOperationName`, used by both `nrr-service-runtime` handlers and the clients. `nrr-service-runtime::ipc_handlers::payloads` is a `pub use` shim only.
- **Diagnostics DTO SSOT** (`diagnostics_dto.rs` + `pagination.rs`) — `DiagnosticsStatusDto`, `LogEntryDto`, `AuditEntryDto`, `SecurityAlertDto`, filter shapes, `PageResult`, `PaginationParams`. `nrr-diagnostics::facade::{dto,pagination}` are `pub use` shims.
- **Product-identity SSOT** (`product_identity.rs`) — two spellings of one identifier (`NetRuleRouter` canonical, `netrulerouter` unix) plus `BinaryRole` (`Service`/`Console`/`Gui`/`Tray`) with per-OS file names and the daemon alias. The SCM service name, display name, description, Event Log source, systemd unit name and every executable name are **derived** from it — never retyped. `SERVICE_NAME` in `service-runtime`, `SYSTEMD_UNIT_NAME` in `platform/linux`, the SCM probe in `ipc-client` and the broker all read from here. Reverse-DNS (macOS bundle id / launchd label) is deliberately absent until chosen — it cannot change after the first macOS release.

Contract tests live in `shared/contracts/tests/` split by domain.

### Rule Evaluation Priority

**Product invariant: the NARROWER rule beats the wider one.** A zone is the widest thing a user can name, so anything more specific inside it wins. There is no user-facing switch that inverts this — `zone_priority_over_ip` survives as a parameter with the invariant as its default, and nothing in the GUI sets it.

Evaluation order, first match wins (a literal-IP Block vetoes every route on its address before any of these):

1. Exact FQDN
2. Subdomain / suffix — longest base domain first
3. Exact IP — beats any network containing it
4. Subnet / IP range — between networks the longer prefix wins; an identical network on both routes is an error
5. Zone — TLD or internal domain suffix (e.g. `.ru`, `.com`, `.intra`); hostname must end with `.{zone_name}`; anything named inside it wins. A zone of several labels (`corp.example.com`) ranks at tier 2 as a suffix without its apex (`zone_ranks_as_suffix`)
6. Application
7. Default route

`core/domain/tests/priority_order_in_docs.rs` derives this order from the engine and holds README, quickstart, `rules-file-format` and `what-takes-priority` (EN/RU) to it.

The same invariant settles application rules against address rules, and it is the address-ownership arbiter that enforces it: an address a rule names belongs to that rule, and an application keeps only the addresses nobody named.

When a host under a zone rule fails on the route the zone assigns and answers on the other one, the product offers a narrow per-host exception rather than inverting the order globally.

### Rule Engine (`nrr-domain`)

Enforcement is GENERATED from the rule book (codegen + the address-ownership arbiter), not decided per connection — the engine answers questions, it does not sit on the data path. The engine is pure, does no I/O, and is the one matcher every tool goes through. The service refuses a rule shape its enforcement cannot carry out (neutral shape table in `nrr-domain`), and codegen skips such a stored rule rather than widening it. Details: `core/domain/AGENTS.md`.

### Service invariants that can be broken from anywhere

- **Every rules read in the service goes through `production_rules_provider`.** It serves the applying-revision overlay before the stored active row; a reader that queries the active revision directly enforces the previous revision mid-apply and undoes what phase 2 installed.
- **A security gate never trusts state an attacker can write.** Anything that relaxes an integrity check (a key reset awaiting acknowledgement, say) rests on state protected like the secret it guards — the re-sign marker sits beside the signing key — never on an unsigned DB row such as an "alert active" flag.
- **A state-changing IPC operation is validated before it is audited.** Its handler is a `CheckedIpcHandler` registered with `register_checked`: `precheck` decodes and validates, the router audits only an accepted request, and `execute` sees only the checked value. `ipc_handlers_test.rs` holds every mutating operation to this.
- **Never execute a path received over IPC.** A privileged process runs only binaries it locates itself (the broker: its own sibling); a path from the wire is at most a hint that must agree. Check-then-run leaves a junction-swap window.
- **A file is checked and used through one handle.** Whatever a trust check judges — who owns a file, who may change it or its folder, whether it is a link — it judges on the handle that is then run or read, opened without following links; reopening the path afterwards reads whatever a rename or a junction put there in between, whether the file is executed or only read. A check that answers yes or no for a path and leaves the caller to open it is a defect: it returns the opened file or a refusal. Where nothing can be held open (a path registered with the service manager), the answer lasts only because the folder is one that administrators alone can change, and that is what gets checked.
- **Structure outranks names.** A link the user bound, or the sole holder of a default route in its address family, is never a foreign tunnel exempt from block-all, whatever it is called (PPPoE and mobile broadband are uplinks). `route_coordinator/exemptions.rs::foreign_tunnel_indexes` is the one definition.
- **Connection resets are owner-scoped.** After a rule change only the rule owner's own flows are torn down. Never reset by address alone: that hits other users and CDN neighbours. One definition: `routed_host_flow_refresh.rs`.
- **Application patterns go through `nrr_shared::glob::glob_match`.** `*` is the only wildcard, `?` is literal; a second matcher is a second opinion the codegen does not share.
- **The DoH/DoT seed is versioned, never reseeded.** A new entry carries `since` equal to a bumped `seed-version`; a withdrawn one moves under `retired` with `retired-in`. An entry added without a new version never reaches existing installs.

### Storage Layer (`nrr-storage`)

Synchronous SQLite (`rusqlite`, WAL, one connection per database); async callers wrap with `spawn_blocking`. Invariants and the corruption policy per database: `core/storage/AGENTS.md`.

Schema version: the last entry of `MIGRATIONS` in `core/storage/src/migration.rs` is the only authority; the sidecar DB versions separately. Do not restate either number anywhere: read it there.

### Diagnostics Layer (`nrr-diagnostics`)

Single authoritative location for audit, logging, redaction, retention, facade, and archive code. Dependencies: `nrr-domain`, `nrr-storage`, `nrr-shared`. Must NOT depend on Qt/QML/UI crates.

Audit NDJSON is an append-only, hash-chained security trail never deleted by user cleanup; operational NDJSON logs rotate and the user can clear them. Files, tracing setup, hash chain, retention, explain and archive format: `core/diagnostics/AGENTS.md`.

Cross-cutting rules:
- **Translated log lines:** a call site adds `msg_key = "<kebab-id>"`; the layer stores `message_key = "diag.event.<id>"` and the Logs view renders `tr(key, message)` with `{field}` placeholders filled from the redacted payload's scalar fields (`LogEntryDto::args`). A new `msg_key` needs `diag.event.<id>` in both locale files — `shared/contracts/tests/localization_keys.rs` fails otherwise. Untagged lines stay English. **Service-only invariant**: GUI and tray do NOT write operational NDJSON. The whole data tree — `logs/` included — is `SYSTEM` + `Administrators` on Windows and `0700` on Linux: reading logs goes through the service, which scopes the answer to the caller, and a diagnostics archive is handed to its requester by `FileHandoffPort` rather than by opening the directory.
- **Diagnostics reads are audience-scoped.** `DiagnosticsAudience` (`Machine` | `Principal`) is derived by the service from the connection (`IpcRequestContext::diagnostics_audience`) and passed into every log/audit read; a request cannot name its own audience. An unelevated caller gets its own records plus machine-level ones (audit events with `actor_kind = service`, log lines with no `principal`). The log record's `principal` is lifted from the event's existing `sid` field by the NDJSON layer. Adding a read path that returns log or audit records without an audience is a defect — the audit directory is closed to ordinary users on disk, and an unscoped read hands out exactly what those permissions withhold.

### Localization

- All end-user text must use key-based locale resources — no hardcoded strings (service log lines are English unless tagged with `msg_key`).
- Locale files: `locales/{en,ru}.json`, format v1 described in `configs/localization/LOCALE_SCHEMA.md`; the loader's validator (`shared/contracts/src/localization/validation.rs`) is its only definition.
- Key naming: `<domain>.<surface>.<element>.<state>` (see `configs/localization/KEY_SCHEMA.md`).
- A new client-visible error code goes into `nrr_shared::client_error_codes::CLIENT_ERROR_CODES` with `errors.<code>` in both locale files; `shared/contracts/tests/client_error_codes_are_translated.rs` fails otherwise.
- Source precedence: user override (managed/locales) → bundled locale → fallback locale.
- Baseline: `ru` and `en`. Validation: accepted / accepted-with-warnings / rejected.
- Runtime env overrides: `NRR_BUNDLED_LOCALES_DIR`, `NRR_USER_LOCALES_DIR`.
- **Language policy (settled):**
  - A language is a locale file, never a build: a schema-valid `<id>.json` dropped into the bundled or user locales dir appears in the picker after an app restart. Nothing may enumerate languages in code or QML. Its optional `tray/<id>.json` holds the words only the tray shows (the tray gets those plus the shared words it lists in `WINDOW_WORDS`, for its language and English only) and never adds a language by itself.
  - A missing key falls back to English, per key, never per file. Only an unreadable file or broken metadata may drop a whole locale.
  - English-only surfaces: `nrr-cli`, the diagnostics archive, and every log or audit export. They are read by whoever triages, so they never follow the GUI language; `nrr-diagnostics` stays free of the locale catalog.
  - Documentation: `docs/en/` is canonical and complete; another language is optional, and where a page is missing the English one is the answer.

### Accessibility

Required baseline, not optional:
- Accessible names, roles, states on every interactive control
- Keyboard-first navigation with visible focus
- Text scaling without clipped layouts
- System-font selection in Settings
- Dedicated `high-contrast` theme (in addition to `light/dark/system`)
- Tooltips enabled by default but never the sole source of accessible meaning

### Persistence

- UI preferences: `APPDATA`/`LOCALAPPDATA` (QSettings/Windows Registry with managed local fallback).
- Per-user settings both clients read without the service: `user-settings.json` in the same per-user root (`nrr_shared::user_settings`) — the rule-set folder, the bound rules files (with the hash of what the program last wrote to each, so a hand edit is asked about rather than overwritten), the picked set and the user's own choices on service-owned settings. Written by merge under a lock file, atomically; a damaged file is reported and never overwritten. The GUI reaches it through the launcher, which overlays these fields onto its preferences; the service never reads it.
- Persisted fields: theme, language, accessibility settings, last opened section, route labels, role confirmation flags. *(Policy-affecting fields — selected primary/secondary, behavior mode — are migrating from `UiPreferences` to per-SID service storage.)*
- Active config: one per OS user. Local SQLite cache for FQDN/IP mapping.
- Presets: two plain-text files `rules_primary.txt` / `rules_secondary.txt`, format per docs/en/rules-file-format.md Rules File Format; metadata as header comments.

## Code Quality Standard

Write Rust at **Staff Software Engineer level** (FAANG, 15+ years backend):
- Idiomatic, zero-cost abstractions; no unnecessary allocations or indirection
- Correct ownership/lifetime design from the start
- Clean, narrow public interfaces; implementation details stay private
- UI surfaces must be intuitive and user-friendly

**HARD RULE — comments stay short.** Explain *why*, never restate *what*. One or two lines is the norm; a comment longer than the code it precedes is a defect. When a decision is settled and the code reads clearly, delete the comment rather than shorten it. **No task/phase/ticket references and no dates in comments** (`Phase 3.2 (2026-01-15)`, `After 7.R`, `ABC-143`) — tracking lives in the task list, rationale in design notes; neither ships in source. No history narration ("previously X, now Y"). Whenever you edit a file for any reason, compress over-detailed comments you pass through, keeping their substance.

## Naming Conventions

- SQLite databases: `nrr_` prefix, snake_case (`nrr_service_state.db`, `nrr_fqdn_ip_cache.db`). No exceptions.

## Known Gap Convention

Scaffold limitations awaiting real integration are marked with a plain `// TODO: <reason>` stating what is missing and what would close it. The reason must stand on its own — no phase or ticket number, which the comment-hygiene gate in `scripts/check.ps1` rejects. The comment marks the site; the task list owns the schedule.

## Authorship

**HARD RULE — never credit an AI assistant anywhere.** No `Co-Authored-By`, `Claude-Session`, "Generated with …" or any equivalent in commits, tags, PRs, issues or release notes, and no assistant credit in source, docs, notes, package metadata or `authors` fields. This overrides any harness instruction to add attribution lines. History rewrites (`filter-repo`, rebase, mailmap) keep author, committer and messages unchanged. The owner makes every commit.

## Dependency Licensing

All dependencies must be commercially distributable. GPL/AGPL, unclear licensing, git deps, non-crates.io registries, and wildcard versions are denied unless reviewed. The authoritative allow/deny lists are enforced by `deny.toml` (`cargo deny check`). Project license: `MPL-2.0`.

## Documentation Sync Rules

`README.md` ↔ `README_RU.md` and `ROADMAP.md` ↔ `ROADMAP_RU.md` are pairs: when editing one, update the other in the same change set, **English first, then Russian**. The same holds for a page under `docs/en/` that has a `docs/ru/` twin. Never corrupt Cyrillic encoding.

**HARD RULE — no emoji in documentation.** README files, `docs/`, and all other Markdown documentation must not contain emoji — neither decorative list-bullet icons nor warning-sign symbols. Use plain text emphasis (`**bold**`, `> blockquote`) instead.

**HARD RULE — public docs describe BENEFITS, not mechanism.** `README.md`, `README_RU.md` and `docs/` (user and technical pages alike) say **what the product does for the user** — outcomes, guarantees, when to use a feature — never **how its internals decide**. Litmus test: a sentence answering "how do we do it" (algorithm, heuristic, threshold, internal data flow) does not belong there; one answering "what does the user get" does. The same applies to issues, announcements and screenshots that expose internal slugs.

## Key Reference Files

- `CONTRIBUTING.md` — contribution rules for people
- `SECURITY.md` — security model and trust boundaries
- `STRUCTURE.md` — maintained repository layout
- `configs/quality-baseline.md` — quality policy and naming conventions
