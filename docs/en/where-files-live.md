# Where NetRuleRouter keeps its files

**English** · [Русский](../ru/where-files-live.md)

NetRuleRouter stores its data in a few well-known places on your PC. This page tells you what lives where, who writes it, what survives a reinstall, and what is safe to delete by hand.

Nothing here is sent anywhere. Every path below is on your own machine.

The short version: your **rules files** are wherever you saved them and are yours alone; everything else is either shared machine state under `ProgramData` or per-user settings under `AppData`.

## Your rules files

Your two rule files — one for the main route, one for the additional route — live **where you chose to put them**. NetRuleRouter never moves them and never keeps a hidden second copy.

These are plain text. You can read them, edit them in any editor, copy them to another PC, and put them under version control. If you only ever back up one thing, back up these.

## Shared machine state: `C:\ProgramData\NetRuleRouter\`

Written by the background service, shared by every user of the PC. The folder belongs to the service: only the system and administrators can open it. That is deliberate — it holds the policy that decides where your traffic goes, and the record of who changed it. You will not be able to browse it from Explorer as an ordinary user, and you do not need to: everything in it is reached through the app or the console.

| What | Why it is there | How you clear it |
|---|---|---|
| `nrr_service_state.db` | The rules currently being enforced and the revisions behind "Recent", your route assignments and behaviour settings, and the protected rules you confirmed, with their terms | You do not. Resetting it would mean loading your rules again from your own files |
| `nrr_fqdn_ip_cache.db` | Addresses already looked up, so a routed site works from the first click after a restart | **Settings, Diagnostics and logs**, as an administrator: the cache is shared by the whole computer, so clearing it affects every user. It is rebuilt as you browse; the only cost is a slower first few minutes |
| `nrr_traffic_stats.db` | The traffic counters shown in the app | **Settings, Diagnostics and logs**. You lose the history, nothing else |
| `nrr_conn_history.db` | Each user's connection history: which of their programs connected where, and over which route. Kept 7 days unless the user chooses otherwise, and never more than 50 MB for the whole computer — the oldest goes first | **Settings, Diagnostics and logs**, "Clear my history" erases your own; "Keep connection history" switches it off. In NetRuleRouter only you can read yours; an administrator reads only their own too |
| `logs\` | Operational logs of the service | **Settings, Diagnostics and logs**, as an administrator: the logs cover every user and the service itself, so clearing them is a machine-wide action. To read them, see below |
| `audit\` | The security audit trail | Not offered. It is deliberately excluded from in-app cleanup: it is the record of what changed your routing and when |
| `archives\` | Diagnostic archives you exported | The copy you were handed is yours to delete; the service keeps its own to its retention limit |
| `backups\` | Automatic copies taken before risky operations | Kept to a retention limit, so the safety net stays |

The databases and both log trees keep the retention limits you set in **Settings, Diagnostics and logs** — you do not have to clean up by hand, and with this folder closed to you, you could not do it by hand anyway.

### Getting the logs when you need them

Three ways, none of which require you to open the folder:

- **In the app** — *Settings, Diagnostics and logs*, "Export diagnostic archive". You get the archive in your own folder.
- **`nrr-cli diag export`** — the same archive from a terminal. No administrator rights needed: the service builds it and hands it to whoever asked.
- **`nrr-cli diag logs --tail N`** — the tail of the operational log, printed verbatim. It asks the service, so it needs no administrator rights and shows your own records plus the machine's. When the service is not running it reads the files directly instead, which takes an administrator console.

See [the `nrr-cli` console](cli.md) for the full command set.

The two `.db` files above are meant to be managed by the application itself, through its own settings, import, and export flows. Opening and editing them directly with a generic SQLite tool or any other third-party program is not supported: it can leave the app unable to start, make it apply the wrong routing policy, or lose your settings and rules. There are legitimate reasons to touch a database file outside the app — restoring it from a backup, moving it to another machine — so this is not forbidden, but if you do it, the consequences are yours to deal with.

If the service ever finds that the key it uses to check this database is gone while rules are already stored — a restore that left it behind, for example — your rules are kept: Diagnostics shows a security alert, and rule changes wait until you acknowledge it.

## The service from a portable copy: `C:\Program Files\NetRuleRouter Service\`

Only there when the service was installed from a portable folder — one you unpacked to the desktop or a flash drive. The service runs with system rights, so it is never started from a folder ordinary users can change: the install puts a copy of it here, where only administrators can change anything, and runs that copy. You can move or delete the portable folder afterwards; the service keeps working.

Installing again from a newer portable copy updates this folder. Removing the service, from the app or with `nrr-cli uninstall`, removes it. If an installer put the app under `Program Files` already, this folder is never created.

## Your own settings: `%APPDATA%\NetRuleRouter\`

Per-user, and the place your personal preferences live. On a domain PC with roaming profiles these follow you between machines.

| What | Why it is there |
|---|---|
| `managed\ui-preferences.conf` | Theme, language, font and accessibility settings, window size, the section you had open, your route labels |
| `user-settings.json` | Where your rule sets live, which two rules files are yours and which set is picked, your default for importing active rules, whether the graphical interface loads linked rules at startup, connection names, the licence you accepted, the notices you muted, and your own choices on settings the service keeps. The window and the terminal interface both read it, so they agree even when the service is not running |
| `tui.json` | The terminal interface's own options — line mode, colours, frame lines — how you grouped the connection trace, and when it last told you about a site that does not open |

These files are plain text, and none of them holds the rules themselves. Deleting `tui.json` only resets the terminal interface's own options. Deleting `ui-preferences.conf` gives you a fresh-looking app with your routing untouched. Deleting `user-settings.json` makes the app forget where your rules files are and which set you picked, so it asks again — keep it unless you mean to start over.

## Per-machine cache: `%LOCALAPPDATA%\NetRuleRouter\`

Per-user and deliberately not roaming, because it describes this PC.

| What | Why it is there |
|---|---|
| `snapshot_cache\` | The last state the app saw, so the window can open and show you something useful when the service is not running yet |
| `notification-decisions.json` | Which notifications you have already answered, so the app and the tray icon do not ask you the same question twice |
| `gui_metadata.db` | What the window remembers about your rules — labels, the edits you have not applied yet — none of it routing policy |

All three are safe to delete. The app rebuilds them; the only visible effect is that a notification you dismissed once may be offered again, and rule labels you had typed are gone.

## Temporary files: `%TEMP%\NetRuleRouter\`

Short-lived working files the app windows and the tray icon use to talk to each other, plus the launcher logs that go into a diagnostic archive. Cleared by Windows disk cleanup, and NetRuleRouter sweeps its own leftovers on startup. Safe to delete at any time while the app is closed.

## The same places on Linux

The layout follows the XDG conventions your other applications use, so nothing lands in a surprising folder:

| Windows | Linux | What it holds |
|---|---|---|
| `C:\ProgramData\NetRuleRouter\` | `/var/lib/netrulerouter/` (logs in `/var/log/netrulerouter/`) | Shared machine state written by the service |
| `%APPDATA%\NetRuleRouter\` | `~/.config/netrulerouter/` | Your own settings |
| `%LOCALAPPDATA%\NetRuleRouter\` | `~/.cache/netrulerouter/` | Caches that are rebuilt when missing |
| `%TEMP%\NetRuleRouter\` | `/run/user/<your id>/netrulerouter/` and `~/.local/state/netrulerouter/` | Coordination files for the current session, and the launcher logs |

For a clean start there is the same script with a shell spelling: `./scripts/purge-data.sh`, dry-run until you add `--yes`, and the audit trail stays unless you add `--purge-audit`. It gives the network back first — the packet filters and the DNS redirect the service set up — and deletes nothing if that fails. Where NetRuleRouter came from a `.deb` or `.rpm`, remove the package first (see [Packaging for Linux](packaging-linux.md)); until then the script refuses everything but `--user-only`, which clears only your own profile. Other accounts' files are listed, not deleted: each user clears their own with `--user-only`.

## What survives a reinstall

- **Your rules files** — untouched, they are not in any app folder.
- **Everything under `ProgramData`** — the service picks up where it left off, including the rules currently enforced.
- **Your settings under `AppData`** — theme, language and the rest come back as they were.

An uninstall that offers to remove your data removes the `ProgramData` and `AppData` folders above. Your rules files are never touched, wherever you keep them.

## If you want a clean start

From a repository checkout, one command does all of it:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\purge-data.ps1
```

It prints every place it would remove and removes nothing until you add `-Yes`, which needs an administrator console. It also takes out the tray icon's start-at-sign-in entry. If the service cannot be removed yet — Windows sometimes holds it until the next reboot — the script deletes nothing and says what to do first, because a service left registered would recreate its data at the next start. The security audit trail stays behind unless you also add `-PurgeAudit`, because it is the record of what changed your routing. Your rules files are never touched, wherever you keep them.

By hand, if you would rather see each step:

1. Close the app.
2. From an administrator console, run `nrr-cli uninstall --purge`. That stops the service, deregisters it and deletes the folder it owns — which is the part you cannot delete by hand — except the security audit trail; add `--purge-audit` to delete that as well.
3. Delete `%APPDATA%\NetRuleRouter\`, `%LOCALAPPDATA%\NetRuleRouter\` and `%TEMP%\NetRuleRouter\` if you also want the app to forget your theme, language and window layout — and where your rules files are, which it will ask again.
4. Install the service again and load your rules files.

You get a factory-fresh install with your rules intact, which is the point of keeping them outside the app in the first place.
