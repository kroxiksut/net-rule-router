# NetRuleRouter browser extension

The extension runs on Chromium 120+ and Firefox 128+ with or without the NetRuleRouter desktop application. The popup summarizes the active site, including the source of each setting and any missing permissions. **All sites** opens the list. You can add a site before visiting it or open its editor directly from the popup.

The popup links to the relevant setting when a browser permission is missing. **Reload tab** reloads the page shown in the popup after rules are ready or you have changed a setting. If NRR returns a profile without site lists, open connection settings and check that the service and native host are from the same package.

**Check an address** is available in the popup and under **Sites**. Enter a domain or HTTP(S) URL to preview the assignment, language and time zone, including what the site would inherit if you removed its exception. The check does not open the site, request access or send the address to NRR. If a mixed policy needs a decision that is not already available, the assignment stays unknown. You can open the site editor from the result.

Use **Check this page** in the popup to read the language and time zone exposed to JavaScript in the main document and compare the reported zone with the saved one. The result shows the browser's registered language rule separately from the page language. **Open NRR diagnostics** asks an up-to-date local component to open the desktop Diagnostics section. It sends no page address and starts no network check. In NRR, choose **Check a site** to run the network check yourself. If the component is unavailable, the popup shows the manual path.

Under **Sites → Import and export site exceptions**, download a JSON backup of your local exceptions. The import preview compares saved and incoming values. New sites are selected by default, identical entries are skipped, and replacing a conflict requires selecting it. The file may contain private site names. It carries language and time-zone choices, including inheritance and scope. Browser permissions, global preferences, NRR rules, history and credentials are excluded.

Opening the extension does not opt the user into changes. Saving a language profile requests the necessary site permission and applies that selection. An interrupted, explicitly requested operation can resume when the background starts again.

## Check the installed version

The extension settings show the version loaded by the browser, even offline. In NRR, the browser list compares each available profile version with the extension version for that NRR release. An unpacked extension can have no version in the browser's profile metadata. If NRR shows an unknown version, check the extension settings. This check does not download updates.

After upgrading from 0.1.0 to 0.1.1 on Windows, [register the local component](../browser-native-host/README.md) once to reconnect Chrome, Edge or Yandex Browser to NRR. Use the Windows account that runs the browser. Local profiles work without registration.

If **Restart extension** appears under **NetRuleRouter connection** after you grant permission, save any unfinished edits. Select that button, confirm the restart, reopen the extension settings and select **Check local host**. You can leave the browser open.

To check the rules you received, open **Sites**, clear the search box and select **Main connection** and **Additional connection** in turn. An entry such as `example.com` matches the exact name. An entry such as `*.example.com` represents a subdomain rule. One domain can have both entries. Viewing the lists alone does not apply the settings.

## Current behavior

- Language profiles change the `Accept-Language` request header for matching HTTP(S) **destination hosts**. They do not change `navigator.language`, `navigator.languages`, JavaScript workers, time zones, browser UI language, or other fingerprint properties. A page's third-party requests follow their own destination profiles and available host permissions.
- The default language follows the browser or a manual choice. An exact or more specific rule overrides a broader one. A site can use the browser language even when it would otherwise inherit a different language. Subdomain scope applies only to language. Restoring language inheritance preserves the exact site's time zone.
- Changes affect subsequent requests. Reloading is an explicit user action; the extension does not reload tabs automatically. Sites can still choose language through cookies, account settings, or their own code.
- In supported Chromium browsers, choose **WebRTC mode** under **Available scope**. **Normal** releases NRR's setting. **Public interface only** requests `default_public_interface_only`, which allows UDP and follows the default HTTP route. **Strict** requests `disable_non_proxied_udp`. Previously enabled profiles keep Strict. Changing the selection alone does nothing. Confirm the scope, apply the mode and grant `privacy` when prompted. The `regular` scope covers the profile and may be inherited by incognito windows. Calls and screen sharing may be affected. The extension checks the browser's value and who controls it. Neither the VPN route nor packet delivery is verified by that check.
- **Release this extension's setting** removes NetRuleRouter's WebRTC preference, including when another extension currently takes precedence. The other extension keeps its own preference. The browser may still report a restriction imposed by another extension or policy.
- **Release setting and revoke access** also removes `privacy` after the browser confirms release. If only revocation fails, retry **Revoke access to privacy settings**. If access was lost before release, choose **Allow access to finish removing the setting**. Restoring access can complete a pending removal. Enabling the restriction again requires a new explicit request.
- The popup shows the source of each value. It checks the request header rule and the time zone registration separately. Reload a changed site to use the new settings. A registered rule alone cannot tell what the site received.
- Firefox WebRTC control is disabled in this version: the same setting has different behavior when no proxy is configured. The extension does not substitute a stronger setting silently.

An experimental native host can answer a user-initiated local check and attempt a read-only protocol negotiation with the NRR service. The result describes that check at the displayed time. Host identity as seen by the extension remains unverified. Browser profiles continue to work standalone, and the check leaves browser and NRR settings alone. The extension build does not register the host.

The extension reads capabilities when the host advertises `capabilitiesVersion: 1` in its `hello` response. With a protocol-1 host that supports only `hello` and `service-negotiate`, the extension can still check service status. The versioned capability report leaves browser state, source and inheritance `unknown`. Stored NRR preferences use the separate policy response below.

On Windows and Linux, a compatible host can return the caller's stored language and time zone preferences for the additional connection after an explicit connection check. If the service supplies domain rules, **Sites** shows exact domains and rules that include subdomains for both connections alongside local overrides. The list is informational and may omit rules. The open settings page marks the last received list as out of date if the connection ends.

A returned language can be copied into a site draft and applied using **Save and apply**, which requests permission for that site. **Sites → Apply the NRR profile** opts in to future updates for the additional connection. It requests access to all HTTP(S) sites so it can follow new rules and the configured default. With mixed rules it sends the hostnames of open HTTP(S) tabs to the local NRR service after opt-in. The service uses its cached addresses and rule matcher. Unknown or conflicting decisions keep the local or browser settings. Reload the site after the decision arrives. Local site overrides take priority.

If NRR returns a language and time zone but the connection lists are unavailable under **Sites**, check the NRR service and native host versions. Update both from the same package and verify the host registration for your browser. Some older versions return the profile without site assignments. In that case the shared profile is unavailable and you can still set local overrides.

In **Sites**, pick a city, enter a time zone such as `Asia/Tokyo`, or copy the last received zone from NRR. Check the local time and offset before saving. Copying fills the draft once. Leaving the field empty restores time zone inheritance without changing language. Search by host, language code or zone. The list also includes sites with a time zone alone.

In Chrome, Edge, Yandex Browser and Firefox, choose **Sites → Apply the NRR profile** to follow the time zone of the additional connection. If you already enabled the shared profile in an older version, choose **Enable automatic time zone** when prompted. Without current site rules, the extension keeps browser time or your local override. A local override needs access to its site. Version 0.1.2 restores saved local zones after an update using bundled scripts and the existing site access grant.

In all four browsers a manually entered or copied time zone takes priority for that exact host. Clearing it restores the current NRR time zone if automatic application is enabled and the site belongs to the additional connection. Otherwise the browser time zone applies. Disabling the shared profile keeps your manual choices.

Reload after saving or clearing the time zone. By default only `Intl.DateTimeFormat` in the main document uses the selected zone. Opt in to extended formatting separately in the additional connection profile and in a site's time zone settings. Save the choice and reload. An explicit site time zone uses its own formatting choice. Clearing it restores both settings from the shared profile when applicable.

Extended formatting also covers `Date.toLocaleString()`, `toLocaleDateString()` and `toLocaleTimeString()` and HTTP(S) frames whose entire chain of parents shares the main document's origin. Other origins, opaque frames, blank documents and workers remain outside the scope. Explicit time zones, the system clock, date construction, arithmetic, offsets and `Date.toString()` keep their original behavior. A site may therefore show different times in different places. Country information describes the NRR profile. The extension cannot confirm a site's network route.

## Source and outputs

| Path | Purpose |
| --- | --- |
| `src/ui/` | Popup, Settings, profile list, shared UI code and styles |
| `src/_locales/{en,ru}/` | Extension locale catalogs |
| `src/controller.js`, `src/background.js` | Browser integration |
| `policy/` | Dependency-free Rust policy crate and native tests |
| `manifests/` | Separate Chromium service-worker and Firefox event-page manifests |
| `scripts/build.mjs` | WASM build and unpacked extension assembly |
| `tests/` | Controller, localization and real WASM integration tests |
| `dist/chromium/`, `dist/firefox/` | Generated unpacked extensions; install these directories |
| `policy/target/` | Generated Rust and WASM artifacts |

The build copies the application's icons from `assets/icons/app/`. Generated directories are ignored by Git. Editing `dist/` does not change the source.

Unpacked Chrome and Edge builds share the stable ID declared in `manifests/chromium-id.txt`. The build verifies it against the public `key` in the Chromium manifest. Keep that key across builds so browser profiles and Native Messaging registrations continue to refer to the same extension. A store release uses the ID assigned by its publisher dashboard. Record that ID in NRR before releasing the corresponding store package.

## License

The extension source is available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The included application icons have separate distribution permission and brand restrictions, described in [NOTICE.md](NOTICE.md). Each browser build includes both license texts and the notice. The rest of the repository remains under [MPL-2.0](../../LICENSE), subject to its third-party notices.

## Build and check

Prerequisites: Node.js 22+, Cargo/Rust, and the `wasm32-unknown-unknown` Rust target. The JavaScript package has no external dependencies. Follow the repository's execution rules for the machine on which commands run.

From the repository root:

```powershell
rustup target add wasm32-unknown-unknown
npm --prefix apps/browser-extension run build
npm --prefix apps/browser-extension test
cargo test --manifest-path apps/browser-extension/policy/Cargo.toml --target-dir apps/browser-extension/policy/target
```

The build must precede the JavaScript tests because one test loads the actual release WASM module. The build uses the locked Rust manifest and checks extension locale-key parity. It produces both browser directories; it does not publish or sign them.

The equivalent direct Node commands, from `apps/browser-extension/`, are:

```powershell
node scripts/build.mjs
node --test tests/*.test.mjs
```

### Check the built extension in a browser

Run the following checks separately on a designated test laptop from `apps/browser-extension/`. Set `NRR_TEST_BROWSER` to the absolute path of the browser executable for each run. Each check starts a headless browser in a disposable profile, verifies the loaded ID and version, opens the settings and popup documents, and checks the background response and initial permissions. A successful run prints a JSON result. This checks the popup document in a tab. Opening the toolbar popup, granting access, and connecting to NRR require separate checks.

| Browser | Command | Environment |
| --- | --- | --- |
| Chrome, Edge, Yandex Browser | `node tests/browser-smoke.mjs` | Uses a private debugging pipe. On Windows, install Python 3.8+ with `py -3` or set `NRR_TEST_PYTHON` to the absolute path of `python.exe`. |
| Firefox | `node tests/firefox-smoke.mjs` | Use a disposable test container with only loopback networking. Set `NRR_TEST_GECKODRIVER` to the absolute geckodriver path and `NRR_TEST_ISOLATED=1` inside the container. |

Firefox requires WebDriver access to extension documents in this test. The driver uses [system access](https://firefox-source-docs.mozilla.org/testing/geckodriver/Flags.html#allow-system-access). Run as an unprivileged user with a private network and temporary directory, read-only browser and package files, and no personal data or host sockets mounted. The script refuses to start the driver if it detects an external interface. The temporary installation does not test signing or persistence after restart.

The optional visible-browser acceptance test uses a disposable profile and a loopback HTTP server. Build the extension first on a designated test machine, set `NRR_VISIBLE_ROOT` to a new absolute directory on a drive with sufficient free space, and set `NRR_VISIBLE_EXTENSION` and `NRR_VISIBLE_EDGE` to the unpacked Chromium build and test-browser executable. Run `node tests/permission-browser.mjs` from `apps/browser-extension/` in the interactive desktop session. Grant the displayed request for `127.0.0.1`, then confirm removal of that test profile when prompted. The test checks the original `Accept-Language`, the manually selected `fr-CA`, and the return to inheritance. The result is written to `events.jsonl` in the test directory. The test closes its browser but leaves its profile and log for inspection and safe cleanup; it is not part of the normal Node suite.

## Load for development

For Chrome, open `chrome://extensions`; for Edge, open `edge://extensions`. Enable Developer mode, choose **Load unpacked**, and select `apps/browser-extension/dist/chromium`. After rebuilding, reload the extension on that page and reopen the popup or Settings.

In Yandex Browser with Alice, open `browser://extensions/`, enable **Developer mode** in your test profile and load the same unpacked Chromium package. Leave Developer mode on for this test. After quitting and reopening Yandex Browser 26.12 on Windows, check the **NetRuleRouter** switch on `browser://extensions/`. The unpacked extension can be off even with Developer mode enabled. If it is off, turn it on, reopen the extension settings and select **Check local host**. In the test profile the browser retained the Native Messaging permission. Check time zone changes separately. See [Yandex extension verification guidance](https://yandex.ru/support/browser/ru/security/check-extensions).

For Firefox, open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on**, and select `apps/browser-extension/dist/firefox/manifest.json`. This temporary installation lasts until Firefox closes. Use its **Reload** action after rebuilding. A signed distribution package is not produced by this build.

## Permissions and stored state

Both builds declare `storage`, `activeTab`, `alarms`, `webNavigation`, `declarativeNetRequestWithHostAccess` and `scripting`. Access to sites, `nativeMessaging` for NRR and Chromium's `privacy` for WebRTC require separate permission. A manual global language needs access to all HTTP(S) hosts.

Local profiles retain the requested values even when application is interrupted. Pending operations and script registrations describe browser state. Reload the page and check the result separately. Profiles are stored in this browser without account sync.

## Integration work remaining

- Confirm host identity and connection freshness, and distinguish the intended rule from the actual route.
- Offer opt-in synchronization of selected local exceptions through NRR.
- Verify upgrades, permission changes and time zone coverage across browsers.
- Signed packaging and distribution.
