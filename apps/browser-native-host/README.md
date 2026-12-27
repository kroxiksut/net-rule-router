# Browser native host

This experimental component answers a browser extension's diagnostic requests. The host process has a 60-second lifetime limit. The `hello` response describes the host protocol. An explicit `service-negotiate` request reports `negotiated` after the service's OS identity and protocol exchange are verified, `unavailable` when the service endpoint is absent or refuses the connection, or `unknown` when verification could not be completed. This is a point-in-time negotiation. Browser and host identity as seen by the extension, routing, and protection are outside the scope of the result.

Windows and Linux packaging includes the native host executable. Browser registration is a separate step, and the extension remains usable without the host.

## Register with Chrome, Edge and Yandex Browser on Windows

In the installed or unpacked NRR folder, use the Windows account that runs the browser. Choose `Chrome`, `Edge`, `ChromeAndYandex` or `All`. Install once and use Check to inspect the registrations without changing them.

On Windows, Yandex Browser 26.11 needed the Chrome registration even when its own entry was present. Choose `ChromeAndYandex` to grant both registrations or `All` to include Edge. You can install the `Yandex` entry alone if the same package already owns the Chrome entry. Removing only the Yandex entry can leave the host reachable through Chrome. Revoke the permission in the browser to stop access for that extension.

```powershell
powershell.exe -NoProfile -File .\scripts\register-browser-native-host.ps1 -Action Install -Browser All
powershell.exe -NoProfile -File .\scripts\register-browser-native-host.ps1 -Action Check -Browser All
```

After upgrading from 0.1.0, register the component once even if the previous release was connected. Older registrations remain available to earlier builds. Use the unpacked extension supplied for this release. If a registration conflicts with another installation, the command stops and preserves that installation. Check reports each browser's own entry. [Edge can consult Chromium and Chrome registrations](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging). Confirm the loaded extension version in its settings and use the local component check to verify a live connection.

Before removing or moving NRR, run the command with `-Action Remove -Browser All` for each user who opted in. Use the original release's removal command for its legacy Yandex registration. The NRR installer leaves these per-user registrations alone. Browser installation of the extension and the permission to connect remain separate choices.

## Separate Firefox session with the NRR time zone (Linux)

Save a specific time zone for the additional connection in the NRR browser settings. From a terminal in your desktop session, run `/usr/libexec/netrulerouter/nrr-browser-native-host --firefox-timezone-session` and confirm. Firefox opens a fresh temporary profile, and the selected time zone applies to every tab in that session. Firefox Snap must have run normally at least once so its data directory exists.

To restore inheritance, close every window in the temporary session and confirm reopening in the original terminal. Firefox opens the same temporary profile with the inherited environment. The profile is removed when the workflow finishes, so keep permanent data in your regular Firefox profile. This terminal action does not require Native Messaging registration.

On Linux, `policyReadVersion: 1` advertises `secondary-policy-get`. The host queries the service through its verified connection, using the caller's personal policy for the additional connection. The reply contains language and time zone preferences only. It carries no browser state and cannot change policy.

## Prepare a development manifest

Build the host with `cargo build -p nrr-browser-native-host` on a designated test device. Run one of these commands with Node.js 22+ from the workspace root, substituting the absolute path to the host executable on that device.

```text
node apps/browser-native-host/scripts/manifest.mjs firefox <absolute-host-path>
node apps/browser-native-host/scripts/manifest.mjs chrome <absolute-host-path>
node apps/browser-native-host/scripts/manifest.mjs edge <absolute-host-path>
node apps/browser-native-host/scripts/manifest.mjs yandex <absolute-host-path>
```

Firefox uses the add-on ID declared in the extension source. Chrome, Edge, Yandex and the `chromium` alias use the pinned unpacked ID. Pass a known extension ID as the final argument when generating a descriptor for another build, for example a store release. Each descriptor allows exactly one extension origin. The commands print JSON for inspection. Register the descriptor separately for each browser.

## Capability check

The host advertises the optional read-only capability check with `capabilitiesVersion: 1` in its `hello` response. The protocol-1 `capabilities-get` response marks host identity as `unverified` and reports `unknown` with reason `service-settings-unavailable` for language, timezone and WebRTC. The response includes the version-1 `browserSettings` report with `unknown` for state, source and inheritance. The request makes no call to the service and grants no permission to change settings.
