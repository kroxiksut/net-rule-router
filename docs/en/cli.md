# The `nrr-cli` console

**English** · [Русский](../ru/cli.md)

`nrr-cli` is the administrative console that ships with NetRuleRouter. It exists for one job: keeping the background service healthy — installing it, starting and stopping it, and telling you what is wrong when something is.

Routing policy is not edited here. Rules, adapters, and applying changes live in the application window. That is a deliberate boundary, not a missing feature: a second, unaudited way to change what the machine enforces is exactly what a security-relevant product should not have.

> Pre-release software. Verbs, flags, and exit codes may still change between
> builds. The **text** this console prints is never a stable interface — do not
> write scripts that parse it. Verbs and exit codes are what you may rely on,
> and only from the beta stage onwards.

## Running it

The console is installed next to the application, and it is **not** added to your `PATH` automatically — changing the environment of every future shell is something you should opt into, not something an install does quietly. Either call it by its path, or register it once (see below).

**In PowerShell, being in the console's folder is not enough.** PowerShell deliberately does not run programs from the current directory by name, so `nrr-cli.exe status` fails there with *"is not recognized as the name of a cmdlet, function, script file, or operable program"* — which reads like the file is missing even though it is right there. Prefix it with `.\`:

```powershell
.\nrr-cli.exe status
.\nrr-cli.exe diag doctor
```

`cmd.exe` does run programs from the current directory, so there the bare name works. On Linux and macOS the same rule as PowerShell applies to the shell — use `./nrr-cli`.

To stop typing a path at all, open **Settings → Service management → Command-line console** in the application and press **Add console to PATH**. It registers the folder for your user only. Terminals that are already open keep the `PATH` they started with: open a new one, or paste the one-line command the panel shows you.

### Verbs that need administrator rights

Verbs marked *administrator* need rights an ordinary console does not have. What happens then depends on who is asking, and the difference is deliberate:

- **In a script** — anywhere the console is not attached to a terminal — nothing changes and nothing pops up. The console prints the exact command to repeat and exits with code `3`, exactly as it always has. An authorisation dialog in the middle of an unattended run is a stall, not a feature.
- **In your own terminal**, it asks: `Retry with elevation? [y/N]`. Answer `y` and it requests rights the way your system does — a UAC prompt on Windows, your polkit dialog on Linux — then runs the command again and prints the result here. Anything other than `y` leaves you with code `3` and nothing done.
- **With `--elevate`**, it skips the question and requests rights straight away. Use this in a wrapper script that has already decided.

Either way the console tries the command *first* and only asks for rights if it is actually refused — so where the service is configured to let you control it unprivileged, nothing prompts at all.

If you decline the system's own prompt, the exit code is `8`, not `1`: nothing ran, and that is worth telling apart from something that ran and failed.

Verbs marked *anyone* never ask. If one of them is refused anyway, the console says what to do instead and exits with code `3`.

On Windows the elevated copy runs hidden and reports back to the console you started it from, so the output does not vanish with a window you never saw.

## Verbs

| Verb | What it does | Needs |
|------|--------------|-------|
| `install` | Register the service with the operating system | administrator |
| `uninstall` | Deregister the service | administrator |
| `start` | Start the service | administrator |
| `stop` | Stop the service | administrator |
| `restart` | Stop, then start the service | administrator |
| `reinstall` | Register the service from this directory and start it | administrator |
| `status` | Whether the service is installed, running, and how it starts | anyone |
| `diag doctor` | Check this installation and report what is wrong with it | anyone |
| `diag logs` | Print the tail of the service's operational log | anyone |
| `diag export` | Ask the service for a diagnostic archive and print its path | anyone |
| `reset-network` | Remove network state a crashed service left behind | administrator |
| `version` | Print the console version | anyone |
| `help` | List the verbs, rendered from the same table this page documents | anyone |

Flags:

| Flag | Verb | Meaning |
|------|------|---------|
| `--start-mode=<auto\|on-demand>` | `install` | Start with the operating system (default), or when the application is launched (Windows; on Linux `on-demand` means started by hand with `nrr-cli start`) |
| `--purge` | `uninstall` | Also delete the service-owned data directory, except the security audit trail. Your rule files are kept either way |
| `--purge-audit` | `uninstall` | Only with `--purge`: delete the security audit trail as well |
| `--confirm` | `reset-network` | Required. Without it the command explains what it would drop and refuses |
| `--stop-service` | `reset-network` | Stop a running service first (ending it if it hangs), then reset |
| `--tail=<N>` | `diag logs` | How many of the newest lines to print. Default 50, maximum 2000 |
| `--elevate` | every *administrator* verb | If the command turns out to need administrator rights, ask the system for them and run it again instead of asking you |

`status` answers without talking to the running service, because that is the question people ask precisely when the service is not answering.

`reinstall` is the answer to what `diag doctor` reports when the registered service is a different copy than the one shipped next to this console — after an update unpacked elsewhere, the operating system keeps starting the previous binary. It registers the service from this directory and starts it, keeping the start mode that was registered and every piece of service-owned data: rules, settings and the audit trail all survive.

`diag doctor` is the command to run before filing a bug. It checks the things that decide where a problem lives — is the service registered, is it running, is the registered binary the one shipped next to this console, does this platform support a background service at all — and prints one report. That report names paths and service states only: no rules, no host names, no addresses, so it is safe to attach to an issue.

`diag logs` prints the newest records of the service's operational log, one per line. It asks the running service, which shows you your own records and the machine's — everyone's when the console is elevated — so it needs no administrator rights. The security audit trail is a separate stream and is never printed here; it travels in the diagnostic archive instead. When the service is not running, which is often when a log is wanted, the console reads the log files directly and says so before the first line: the files hold every user's records, so lines of other users may appear. On an installation whose data directory is locked down — every installation where the service has run — only an administrator console can read those files. Otherwise the command says so and exits with code 3 rather than reporting an empty log; starting the service again is the way back to the log without administrator rights.

`reset-network` is for the machine that lost the network because the service died without cleaning up after itself. It does not undo anything by itself: it runs the service binary's own reset, because the program that applied the state is the only one that knows every piece of it. A running service would put the state straight back, so while it runs the reset refuses and names the variant that stops it first: `--stop-service` stops the service, ends it if it does not stop in time, then resets — the same on Windows and Linux, and the same as the "Stop service and restore network" button in the window. Because open connections can drop when the state goes, the command refuses without `--confirm` and explains what it would remove. Where the service applies no network state yet, it says so and exits with code 6 rather than pretending to have cleaned something.

`diag export` asks the service to build a diagnostic archive and prints where it put it. The console never assembles the archive itself: the application already has that button, and a second assembler would drift until the file you attach to a report depended on which surface produced it. This is therefore the one verb that needs a running service, and it says so rather than falling back to a locally-assembled approximation.

## Exit codes

The exit code is the one part of the output a script may depend on. It is the same set on every operating system.

| Code | Meaning |
|------|---------|
| `0` | The operation completed |
| `1` | The operation was understood but did not succeed |
| `2` | The command line was not valid |
| `3` | An elevated console is required |
| `4` | The service is not installed |
| `5` | The service is installed but not answering |
| `6` | The operation has no meaning on this platform |
| `7` | Refused because a dangerous command was not confirmed |
| `8` | Administrator rights were requested and refused — nothing ran |

`diag doctor` reports warnings without failing: being stopped, or being installed from another directory, exits `0` with the finding printed. A code other than `0` from `doctor` means something is actually broken — and it is the most specific code available, so a script can tell "not installed" (`4`) from "broken" (`1`) without reading the text.

## What this console will not do

These are decisions, not gaps:

- No rule editing, no applying, no switching routes, no pausing enforcement.
- No machine-readable output mode. Not `--json`, not anything else.
- No config file input, no batch mode, no remote target, no resident watch mode.
- No non-interactive privilege: no tokens or keys as a substitute for the operating system's own elevation prompt.

Automation of routing policy is out of scope for this console by design. Keeping a single machine alive — including recovering it — is not, and never will be.

## Structured local diagnostics with `nrr-ctl` (development)

For `security status`, `security alerts` and `security ack-preview`, an explicit authorization refusal from the service during IPC negotiation returns `access-denied` and exit code 3. The client checks the response ID and recognizes only known refusal codes. A pipe read error, a reply to another request or a version mismatch cannot establish that the service denied access. If the summary is unavailable, compare the client and installed service versions. The `status` command can confirm that a service is running even when that version lacks `security status`.

For commands with detailed negotiation errors, `ipc-handshake-access-denied` can also indicate a local Windows pipe access error. The code `ipc-handshake-version` indicates a version mismatch, `ipc-handshake-rejected` an unrecognized refusal, and `ipc-handshake-response` a malformed or mismatched response. The client does not print the service's free-form error message.

The separate `nrr-ctl` client provides a versioned JSON interface for a matching development build of the service. Run it under the current user account. Its currently implemented operations are:

| Command | Result |
|---|---|
| `nrr-ctl status` | Service registration and run state reported by the service manager. |
| `nrr-ctl security status` | A summary of alert availability and audit verification for the calling user. `active-alert-count` includes open alerts that have already been acknowledged. Alerts belonging to other users appear as one entry. Use the administrative `security alerts` list to select an alert. |
| `nrr-ctl security alerts` | Active machine-wide security alerts; requires an elevated administrator. An empty list does not verify store integrity or authorize changes; audit verification remains unknown. |
| `nrr-ctl security ack-preview <alert-id>` | Review a rollback alert and the complete active rule books it would accept. Requires administrator rights. |
| `nrr-ctl security ack-confirm` | Confirm the reviewed alert with the one-use token on standard input. A changed rule set or inactive alert is refused. |
| `nrr-ctl build-info` | Client version and source revision, branch and dirty status when available. |
| `nrr-ctl connections list` | Observed adapter states, assigned roles and reported Fail-Closed state. |
| `nrr-ctl rules list` | The current user's visible rules, revision and `book_source`. Application paths and comments are omitted. |
| `nrr-ctl dns check` | A DNS diagnostic for the current user. The 50-second limit includes all retries. |
| `nrr-ctl events list [--cursor <cursor>]` | A bounded page of fixed DNS and network diagnostic summaries. Use the returned `next-cursor` for the next page; a page can contain no matching summaries. |
| `nrr-ctl connections preview <primary\|secondary> <adapter-id> [--expect-fingerprint <fingerprint>]` | Read-only preview of an adapter assignment against the current user's stored policy and cached live adapter snapshot. |
| `nrr-ctl connections propose <primary\|secondary> <adapter-id> --expect-fingerprint <fingerprint>` | Prepare an assignment against the previewed policy fingerprint. |
| `nrr-ctl connections unbind-propose <primary\|secondary> [--expect-fingerprint <fingerprint>]` | Prepare removal of one saved role assignment. |
| `nrr-ctl connections confirm` | Confirm a prepared connection change using the token on standard input. |
| `nrr-ctl rules preview <primary\|secondary> domain <domain> (--base-revision <revision>\|--no-rules)` | Preview adding a domain rule. |
| `nrr-ctl rules preview <primary\|secondary> add <kind> <value> (--base-revision <revision>\|--no-rules)` | Preview adding a rule. The kind is `domain`, `zone`, `exact-ip`, `subnet`, `ip-range` or `application`. |
| `nrr-ctl rules preview <primary\|secondary> edit <rule-id> <kind> <value> --base-revision <revision>` | Preview replacing a rule's match while preserving its action, comment and enabled state. |
| `nrr-ctl rules preview <primary\|secondary> enable\|disable <rule-id> --base-revision <revision>` | Preview changing a rule's enabled state. |
| `nrr-ctl rules preview <primary\|secondary> action <rule-id> <route\|block\|verify-primary> --base-revision <revision>` | Preview changing the rule's action. |
| `nrr-ctl rules preview <primary\|secondary> comment <rule-id> <text> --base-revision <revision>` | Preview changing the rule's comment. An empty string clears it. |
| `nrr-ctl rules preview <primary\|secondary> delete <rule-id> --base-revision <revision>` | Preview deleting one rule from the given revision. |
| `nrr-ctl rules confirm` | Confirm a prepared rule change using the token on standard input. |

Use the revision returned by `rules list`. Each preview produces a one-use confirmation token. Changes pass through the service's normal review and protection checks. Automation cannot change rules requesting a protection override or replace a compound match.

Each response contains `schema_version`, `command`, `ok` and either `result` or `error.code`. Exit code `0` indicates a successful operation, `1` a failed or invalidated observation, `2` invalid arguments, `3` denied access, `5` an unavailable service or observation, and `6` an unsupported operation. For DNS checks, `result.status: "complete"` indicates that the observation finished. Inspect the readiness fields for the actual outcome. The diagnostic does not change resolver settings; it does not certify the routing path or absence of leaks. The existing operating system permissions and service authentication apply throughout.

For example, `nrr-ctl status` can return the following JSON when the service is running.

```json
{"schema_version":1,"command":"status","ok":true,"result":{"registered":true,"run_state":"running","start_mode":"with-windows","source":"service-manager"}}
```

A completed DNS response includes the service-issued `ticket` with `instance-id` and `check-id` for correlation. It does not authorize changes. The service can issue a new ticket for an automatic check already running for the same user and network generation. This does not restore resolver settings.

If the service is busy or the interval between checks has not elapsed, the client retries the start request once a second. If an observation becomes stale, the client can request a new check up to twice. It accepts only a newer ticket from the same service instance. If the service stays busy before issuing a ticket, the client returns `observation-busy`. If a check is still pending at the deadline, it returns `observation-timeout`. An invalidated observation that cannot be renewed in time returns `observation-invalidated` without the stale readiness snapshot.

```json
{"schema_version":1,"command":"dns.check","ok":false,"error":{"code":"observation-invalidated"}}
```

A snapshot beyond 4096 rows, or a JSON result beyond 4 MiB, returns `snapshot-too-large` instead of a partial list. A valid commit and dirty status supplied at build time can be embedded in the client's response. Missing or invalid provenance is reported as `null`.

A direct Cargo build reads the checkout revision when Git is available. A valid `NRR_BUILD_COMMIT` and its accompanying `NRR_BUILD_REF` and `NRR_BUILD_DIRTY` values take precedence. An archive without `.git` can supply `packaging/source-revision.txt`; unavailable fields remain `null`.

The security summary is scoped to the caller's audience: its alert count is not an exact machine-wide count. The current verifier cannot distinguish an unavailable audit source from a broken chain, so `audit-chain-ok` is always `null` in this summary; it does not establish whether the chain is intact or broken. Other unknown values are also `null`; the count is unknown when alert storage cannot be read. An elevated administrator can review and acknowledge a rollback alert with `security ack-preview` and `security ack-confirm`. The preview contains all affected users' rules and must be handled as sensitive data. An incomplete or oversized review is refused.

Event summaries contain only a timestamp and a fixed event kind; each page examines at most 50 source entries using the caller's diagnostic audience, even for an elevated client. Connection previews report the selected adapter, current binding, and a fingerprint of the observed stored policy. Supply that fingerprint to detect a changed policy on a later preview. The fingerprint is not an approval or a durable compare-and-swap revision. All previews require review and leave the policy unchanged.

Review the returned proposal before confirming it. Confirmation reads its token from standard input until EOF, not from a command-line argument. Tokens are bound to the caller and reviewed operation, are single-use, and can be rejected when the underlying state changes. A successful confirmation records the policy change; it does not by itself prove the operating system routed traffic through the selected connection.

For an explicitly isolated test profile, `scripts/nrr-ctl-acceptance.py --help` describes the acceptance run and guarded recovery. It requires two reconstructible bindings, a third usable unassigned test adapter and a committed caller-owned rule book. `book_source` distinguishes `caller`, `baseline`, `managed`, `applying` and `unknown`; an older service without this information is treated as unknown. Deleting a temporary rule cannot restore inheritance of a baseline book, so the script refuses those profiles before making changes. The script checks the DNS result and verifies the original policy and rule fingerprints after restoring its temporary changes. Keep the private recovery journal until restoration is verified. Journals from earlier versions require manual review. This control-plane test does not establish packet enforcement.

The saved name of each connection must match `assignment_name`. On Windows the service may also record the same MAC address as `win-mac:XX-XX-XX-XX-XX-XX`. The runner accepts a single alias in this form only when it exactly matches the stable MAC address. If the service records it asynchronously, the runner polls the policy for up to eight seconds without repeating the assignment. Restoration requires the original full policy fingerprint.

Use `--preflight` in place of `--journal` to check the same prerequisites without changing policy or writing a journal. Supply the trusted absolute `--ctl` path, `--hostname`, `--adapter-id` and `--confirm-isolated-test` as for the acceptance run. This starts a DNS observation and reads a connection preview. `preflight-ready` does not confirm an alert, apply a rule or verify enforcement.

For an empty rulebook, preflight checks that deleting the temporary rule would restore the original bytes. A different schema version or extra JSON whitespace changes the fingerprint even when both lists are empty. If this check fails, use a separate test profile with a canonical empty book. Leave the original book intact.

For a live rollback-alert check, use an isolated test profile with an independently identified active alert. An ordinary user should be denied `security alerts` and `security ack-preview`. An elevated administrator can list alerts, select the exact rollback alert and inspect the complete `active-rules` returned by `security ack-preview <alert-id>`. Keep the response private. Only after reviewing those books may the administrator pass its `confirmation-token` to `security ack-confirm` on standard input. If the result is unknown, do not repeat the confirmation blindly. Read the current alerts and the audit trail before deciding how to proceed. An empty alert list alone does not prove that the audit chain is intact.

If the counter shows one alert and `security alerts` is empty, open Diagnostics and look for an acknowledged alert. For an acknowledged rules store rollback, an elevated administrator can choose “Verify rules and close alert” (press `f` on the selected row in the TUI). The service compares every user's active rule revisions and contents against the fingerprint recorded when that particular alert was acknowledged. A mismatch or a missing fingerprint leaves the alert open. This includes acknowledgements made before fingerprints were recorded.

`security ack-confirm` returns exit code 5 with `confirmation-rejected` when the service rejects the confirmation, `operation-failed` when the reported operation failed, or `confirmation-result-unknown` when completion cannot be established. Treat the token as single-use. After a failure or unknown result, inspect the current alert and audit state before obtaining a fresh preview and deciding whether to confirm again.

For an administrative rollback acknowledgement, the service records preparation before changing the alert state and records completion after the state is saved. An interruption can leave a saved acknowledgement with only the preparation record. In that case, inspect the persisted alert and audit records before taking further action.

### Why a Linux administrator may receive `access-denied`

To list alerts, the service checks both the caller's UID and the client profile. If the service cannot read the `nrr-ctl` process's `/proc/<pid>/exe` link, it cannot verify that profile. It may reject protocol negotiation before reading any alerts. Exit code 3 alone does not identify the stage that failed.

In an isolated test environment, check whether the service can identify the client process. Reading the link in the opposite direction does not establish this. Within the same user namespace, compare the client's permitted capabilities (`CapPrm`) with the service's effective capabilities (`CapEff`). Even with matching UIDs, extra client capabilities can prevent the service from reading the link. Keep profile verification enabled and avoid granting the service extra privileges for the test.

For a control run in rootless Podman, run the test client as container UID 0 in a separate systemd unit with `NoNewPrivileges=yes`. Limit its `CapabilityBoundingSet` to capabilities already available to both the client and the service. Start with the read-only `security alerts` command. Separately verify that an ordinary user still receives a denial.
