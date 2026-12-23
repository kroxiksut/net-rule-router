# Supported systems

**English** · [Русский](../ru/supported-systems.md)

What the first alpha runs on, in which variant, how it is delivered there, and which systems it has actually been run on.

Every system gets one of two variants:

- **full** — the window and the tray, the background service, the `nrr-cli` console and the `nrr-tui` terminal interface;
- **without the window** — the service, `nrr-cli` and `nrr-tui`, which covers the same features from a terminal.

For Windows, the "Checked" column describes the evidence:

- **on a machine** — installed, used with real rules and removed again on that system;
- **by documentation** — compatible according to the distribution's own documentation and package repositories; we do not keep a test machine for it;
- **not yet** — a check on a real system is planned; compatibility is not established.

Linux evidence is described separately below and does not inherit these labels.

If you run it somewhere not checked on a machine, a word on how it went helps more than anything else: in an [issue](https://github.com/kroxiksut/net-rule-router/issues) or in the Telegram channel [t.me/netrulerouter](https://t.me/netrulerouter).

## Windows

| System | Architecture | Variant | Delivered as | Checked |
|---|---|---|---|---|
| Windows 11 | x64 | full, or without the window | portable ZIP, EXE installer, MSI | full: on a machine |
| Windows 10 | x64 | full, or without the window | portable ZIP, EXE installer, MSI | full: on a machine |
| Windows 11 on ARM | ARM64 | full, or without the window | portable ZIP | not yet |
| 32-bit Windows | x86 | not supported | — | — |

Installing the background service takes administrator rights once; everyday use does not.

## Linux

The service needs **systemd** and **nftables**. The window needs **Qt 6.6 or newer**; packages without the window do not require Qt. Version numbers and successful installation alone do not establish that service authentication, rules or Fail-Closed work. Checks below describe only the scenarios actually exercised, not a guarantee for every package, architecture or network configuration.

**`nrr-ctl` limitation on older Linux:** its service-backed commands require kernel `SO_PEERPIDFD` and systemd `GetUnitByPIDFD` to authenticate the service. In a Debian 10 guest with kernel 4.19 and systemd 241 the service started, but these APIs were unavailable and `nrr-ctl connections list` returned `ipc-observation-unavailable`. A compatible glibc version or a previous installation check does not establish that these commands or network policies work on an older system. Distributions may backport APIs, so verify the actual kernel and systemd capabilities.

| System | Evidence and status |
|---|---|
| Ubuntu 26.04 LTS, x86_64 | Previously run on a machine with the window. This does not by itself establish the current build's network guarantees. |
| Astra Linux 1.8, x86_64 | Previously run without the window on a machine; the full variant and current network guarantees remain unverified. |
| RED OS 8, x86_64 | Previously run without the window on a machine; the full variant and current network guarantees remain unverified. |
| Ubuntu 24.04; Debian 13; Fedora; RHEL 10 family; openSUSE Leap 16 and Tumbleweed; ALT p10 and p11 | Candidates, not yet verified for the current alpha. Actual kernel and systemd capabilities and the required network scenarios must be checked. |

Ubuntu 22.04, Astra Linux 1.7, RED OS 7.x, Debian 11 and 12, RHEL 8 and 9 and their derivatives, and openSUSE Leap 15.6 are outside the target support for this alpha. This decision does not mean that every component fails on them; prior runs on Astra 1.7 remain historical evidence only. Other distributions and ARM64 are unverified rather than supported by implication.

On an offline Ubuntu 22.04.5 x86_64 cloud-image guest with kernel 5.15.0-208, systemd 249.11-0ubuntu3.23 and glibc 2.35, a headless test archive was installed and the service started. `nrr-ctl connections list` returned `ipc-observation-unavailable` (exit 5), and systemd did not expose `GetUnitByPIDFD`. The cause of the IPC error was not established. The guest had no network interfaces, so rules and Fail-Closed were not tested. This observation applies to that configuration and does not establish that all Ubuntu 22.04 variants or components behave alike.

For package variants and architecture availability, see [Linux packages](packaging-linux.md). No ARM64 build has been checked on a real system yet.

## macOS

Not supported yet; it comes after Linux (see the [roadmap](../../ROADMAP.md)).
