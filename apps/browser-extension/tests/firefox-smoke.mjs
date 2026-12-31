// A temporary add-on in a fresh headless Firefox profile, using WebDriver Classic.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
import { networkInterfaces, tmpdir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const root = fileURLToPath(new URL('../', import.meta.url));
const extension = join(root, 'dist', 'firefox');
const executable = process.env.NRR_TEST_BROWSER;
const driver = process.env.NRR_TEST_GECKODRIVER;
// This Firefox driver needs access to moz-extension: documents. Never expose
// that WebDriver session on a shared workstation or a networked test host.
assert(process.env.NRR_TEST_ISOLATED === '1' &&
  Object.values(networkInterfaces()).flat().every(address => address.internal),
  'Use a disposable, loopback-only test environment with NRR_TEST_ISOLATED=1.');
assert(executable && isAbsolute(executable), 'Set NRR_TEST_BROWSER to an absolute Firefox binary path.');
assert(driver && isAbsolute(driver), 'Set NRR_TEST_GECKODRIVER to an absolute geckodriver path.');
const json = async path => JSON.parse(await readFile(path, 'utf8'));
const { version } = await json(join(root, 'package.json'));
const source = await json(join(root, 'manifests', 'firefox.json'));
const id = source.browser_specific_settings.gecko.id;
const manifest = await json(join(extension, 'manifest.json'));
assert.equal(manifest.browser_specific_settings.gecko.id, id);
assert.equal(manifest.version, version);
assert.equal(source.version, version);
assert.equal(manifest.options_ui.page, 'ui/options.html');
assert.equal(manifest.action.default_popup, 'ui/popup.html');

const parent = await realpath(tmpdir());
const dir = await mkdtemp(join(parent, 'nrr-firefox-smoke-'));
const uuid = randomUUID();
let endpoint;
let session;
let child;
let stopped;

async function call(method, path, body) {
  const response = await fetch(endpoint + path, {
    method, redirect: 'error', signal: AbortSignal.timeout(path === '/session' ? 30000 : 15000),
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const { value } = await response.json();
  if (!response.ok) throw new Error(method + ' ' + (path === session ? 'session' : path.split('/').at(-1)) + ': ' + value?.error);
  return value;
}

async function verifyPage(path, check) {
  await call('POST', session + '/url', { url: 'moz-extension://' + uuid + '/' + path });
  const data = await call('POST', session + '/execute/async', {
    args: [],
    script: `const done = arguments[arguments.length - 1];
      const byId = id => document.getElementById(id);
      const { runtime, permissions, i18n } = browser;
      const text = key => i18n.getMessage(key);
      (async () => {
        const reply = await runtime.sendMessage({ type: 'getState' });
        const state = reply.state;
        const grants = await permissions.getAll();
        for (let i = 0; i < 80; i++) {
          if (byId('connection')?.textContent === text('connection_disconnected') && (${check})) {
            return {
              id: runtime.id, version: runtime.getManifest().version,
              ready: reply.ok && reply.integration === 'disconnected' && reply.regionalStatus === 'off'
                && state.schemaVersion === 1 && state.revision === 0 && !state.pending
                && state.global.languageMode === 'system' && !state.regionalEnabled && !state.webRtc.enabled
                && state.profiles.length === 0 && reply.localTimezones.registeredHosts.length === 0,
              clean: grants.origins.length === 0 && !grants.permissions.includes('nativeMessaging'),
            };
          }
          await new Promise(resolve => setTimeout(resolve, 50));
        }
        return 'not initialized';
      })().then(done, error => done(error.name));`,
  });
  assert.deepEqual(data, { id, version, ready: true, clean: true }, path + ' failed its startup checks');
}

async function main() {
  const args = ['--host', '127.0.0.1', '--port', '0', '--profile-root', dir, '--allow-system-access'];
  child = spawn(driver, args, {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, MOZ_HEADLESS: '1', MOZ_NO_REMOTE: '1', MOZ_CRASHREPORTER_DISABLE: '1',
      HOME: dir, TMPDIR: dir, TEMP: dir, TMP: dir, XDG_CACHE_HOME: dir, XDG_CONFIG_HOME: dir },
  });
  stopped = new Promise(resolve => child.once('close', resolve));
  endpoint = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('geckodriver startup timed out')), 12000);
    timer.unref();
    let tail = '';
    function consume(chunk) {
      tail = (tail + chunk).slice(-4096);
      const match = tail.match(/Listening on 127\.0\.0\.1:(\d+)\s/u);
      if (match) {
        clearTimeout(timer);
        resolve('http://127.0.0.1:' + match[1]);
      }
    }
    child.stdout.on('data', consume);
    child.stderr.on('data', consume);
    child.once('error', reject);
    stopped.then(() => reject(new Error('geckodriver exited during startup')));
  });
  const result = await call('POST', '/session', { capabilities: { alwaysMatch: {
    browserName: 'firefox',
    'moz:firefoxOptions': { binary: executable, args: ['-headless', '-no-remote'],
      prefs: { 'extensions.webextensions.uuids': JSON.stringify({ [id]: uuid }) } },
  } } });
  assert.match(result.sessionId, /^[a-f0-9-]{36}$/u);
  session = '/session/' + result.sessionId;
  assert.equal(result.capabilities['moz:headless'], true);
  const loaded = await call('POST', session + '/moz/addon/install', { path: extension, temporary: true });
  assert.equal(loaded, id);
  await verifyPage(manifest.options_ui.page, `byId('extension-version')?.textContent === runtime.getManifest().version
    && byId('site-profiles')?.hidden === false && byId('add-profile')?.textContent === text('add_site_profile')`);
  await verifyPage(manifest.action.default_popup, `byId('open-options')?.textContent === text('all_sites')
    && byId('current-host')?.textContent === text('unsupported_page') && byId('webrtc-state')?.textContent`);
  const named = process.env.NRR_TEST_NAMED === '1';
  if (named) {
    const { namedSiteFlow } = await import('./named-site-flow.mjs');
    await verifyPage(manifest.options_ui.page, "byId('named-add')?.textContent");
    const result = await call('POST', session + '/execute/async', {
      args: [], script: 'const done = arguments[arguments.length - 1]; (' + namedSiteFlow.toString() + ')().then(done);',
    });
    assert.equal(result, 'linked');
  }
  // Uninstalling while the popup is the last tab can close Firefox before WebDriver ends.
  await call('POST', session + '/url', { url: 'about:blank' });
  await call('POST', session + '/moz/addon/uninstall', { id });
  return { ok: true, browser: 'Firefox/' + result.capabilities.browserVersion, extensionId: id, version,
    options: true, popup: true, optionalPermissionsGranted: false, ...(named && { namedProfiles: true }) };
}

let report;
let failure;
try {
  report = await main();
} catch (error) {
  failure = error;
} finally {
  try {
    if (session) await call('DELETE', session);
  } catch (error) {
    failure ??= error;
  } finally {
    if (child?.pid && child.exitCode === null) {
      child.kill();
      await Promise.race([stopped, delay(5000, undefined, { ref: false })]);
      if (child.exitCode === null && child.signalCode === null) throw new Error('geckodriver still running');
    }
    assert.equal(await realpath(dir), dir);
    assert.equal(dirname(dir), parent);
    await rm(dir, { recursive: true, force: true, maxRetries: 5 });
  }
}
if (failure) {
  process.exitCode = 1;
  console.error(failure.message);
} else {
  console.log(JSON.stringify(report));
}
