import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { access, mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as pause } from 'node:timers/promises';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const extension = join(root, 'dist', 'chromium');

function requireSmoke(condition, message) {
  if (!condition) throw new Error(message);
}

function launch(executable, profile) {
  const args = [
    '--headless', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
    '--disable-breakpad', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND',
    '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
    '--user-data-dir=' + profile, 'about:blank',
  ];
  if (process.platform !== 'win32') {
    const child = spawn(executable, args, { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
    return { child, input: child.stdio[3], output: child.stdio[4] };
  }
  const python = process.env.NRR_TEST_PYTHON;
  const pythonArgs = python ? [] : ['-3'];
  const bridge = join(root, 'tests', 'browser-smoke-win.py');
  const child = spawn(python || 'py.exe', [...pythonArgs, bridge, executable, ...args],
    { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
  return { child, input: child.stdin, output: child.stdout };
}

function cdpPipe({ child, input, output }) {
  const pending = new Map();
  let nextId = 1;
  let buffer = Buffer.alloc(0);
  let failed;
  let exited = false;
  const stopped = new Promise(onStop => child.once('close', (code, signal) => {
    exited = true;
    onStop(code ?? signal);
  }));
  function fail(reason) {
    failed ??= new Error(reason);
    for (const { reject, timer } of pending.values()) {
      clearTimeout(timer);
      reject(failed);
    }
    pending.clear();
  }
  child.once('error', () => fail(process.platform === 'win32'
    ? 'Could not start the Windows Python bridge. Check py -3 or NRR_TEST_PYTHON.'
    : 'Could not start the configured browser.'));
  input.on('error', () => fail('Browser CDP input pipe failed.'));
  output.on('error', () => fail('Browser CDP output pipe failed.'));
  output.on('end', () => fail('Browser CDP pipe closed.'));
  output.on('data', chunk => {
    buffer = Buffer.concat([buffer, chunk]);
    let end;
    while ((end = buffer.indexOf(0)) !== -1) {
      if (end > 1024 * 1024) return fail('Oversized browser CDP response.');
      const packet = buffer.subarray(0, end);
      buffer = buffer.subarray(end + 1);
      let reply;
      try {
        reply = JSON.parse(packet.toString('utf8'));
      } catch {
        return fail('Invalid browser CDP response.');
      }
      const request = pending.get(reply?.id);
      if (!request) continue;
      pending.delete(reply.id);
      clearTimeout(request.timer);
      if (reply.error) {
        const unsupported = reply.error.code === -32601 ? ' (unsupported by this browser)' : '';
        request.reject(new Error('Browser CDP rejected ' + request.method + unsupported + '.'));
      } else {
        request.resolve(reply.result);
      }
    }
    if (buffer.length > 1024 * 1024) fail('Oversized browser CDP response.');
  });

  function call(method, params = {}, sessionId) {
    if (failed) return Promise.reject(failed);
    return new Promise((resolveRequest, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error('Browser CDP timed out during ' + method + '.'));
      }, 8000);
      pending.set(id, { method, resolve: resolveRequest, reject, timer });
      input.write(JSON.stringify({ id, method, params, sessionId }) + '\0');
    });
  }
  return {
    call,
    async stop() {
      if (!exited) await call('Browser.close').catch(() => {});
      input.end();
      await Promise.race([stopped, pause(6500, undefined, { ref: false })]);
      // Closing Windows bridge stdin also asks it to close its own browser.
      if (!exited && process.platform !== 'win32') {
        child.kill();
        await Promise.race([stopped, pause(2500, undefined, { ref: false })]);
      }
      if (!exited) {
        input.destroy();
        output.destroy();
        child.unref();
        throw new Error('Browser did not exit. Its temporary smoke profile was retained.');
      }
    },
  };
}

async function evaluate(cdp, session, expression) {
  const result = await cdp.call('Runtime.evaluate', {
    expression, returnByValue: true, awaitPromise: true,
  }, session);
  return result.exceptionDetails ? null : result.result?.value;
}

async function openPage(cdp, url, label, rendered) {
  const { targetId } = await cdp.call('Target.createTarget', { url });
  const { sessionId } = await cdp.call('Target.attachToTarget', { targetId, flatten: true });
  const deadline = Date.now() + 12000;
  while (Date.now() < deadline) {
    const ready = await evaluate(cdp, sessionId, 'document.readyState === "complete" && location.href === '
      + JSON.stringify(url) + ' && typeof chrome.runtime?.sendMessage === "function" && (' + rendered + ')');
    if (ready === true) return sessionId;
    await pause(100);
  }
  throw new Error('Timed out waiting for the ' + label + ' document and its controls.');
}

async function checkPage(cdp, session, expectedId, expectedVersion, label) {
  const result = await evaluate(cdp, session, '(' + (async () => {
    const reply = await chrome.runtime.sendMessage({ type: 'getState' });
    const state = reply?.state;
    const available = reply?.capabilities;
    const timezones = reply?.localTimezones;
    const scopes = [{ permissions: ['nativeMessaging'] }, { permissions: ['privacy'] },
      { origins: ['*://*/*'] }];
    const grants = await Promise.all(scopes.map(scope => chrome.permissions.contains(scope)));
    return {
      id: chrome.runtime.id,
      version: chrome.runtime.getManifest().version,
      ready: reply?.ok === true && state?.schemaVersion === 1 && state.revision === 0
        && state.global?.languageMode === 'system' && !state.pending && Array.isArray(state.profiles)
        && state.profiles.length === 0 && state.webRtc?.enabled === false
        && available?.language === true && typeof available.timezone === 'boolean'
        && typeof available.webRtc === 'boolean' && typeof timezones?.available === 'boolean'
        && Array.isArray(timezones.registeredHosts) && timezones.registeredHosts.length === 0
        && reply.integration === 'disconnected' && reply.regionalStatus === 'off',
      clean: grants.every(granted => granted === false),
    };
  }).toString() + ')()');
  requireSmoke(result?.ready, label + ' did not receive complete standalone getState.');
  requireSmoke(result.id === expectedId && result.version === expectedVersion,
    label + ' loaded an unexpected extension ID or version.');
  requireSmoke(result.clean, label + ' had an unexpected optional permission.');
}

async function main() {
  const executable = process.env.NRR_TEST_BROWSER;
  requireSmoke(executable && isAbsolute(executable), 'Set NRR_TEST_BROWSER to an absolute Chromium executable path.');
  const python = process.env.NRR_TEST_PYTHON;
  requireSmoke(!python || isAbsolute(python), 'Set NRR_TEST_PYTHON to an absolute Python executable path.');
  try {
    await access(executable);
  } catch {
    throw new Error('The configured browser executable is unavailable.');
  }
  const [idText, manifestText, packageText] = await Promise.all([
    readFile(join(root, 'manifests', 'chromium-id.txt'), 'utf8'),
    readFile(join(extension, 'manifest.json'), 'utf8'),
    readFile(join(root, 'package.json'), 'utf8'),
  ]).catch(() => { throw new Error('Build dist/chromium and keep the repository manifest and ID files available.'); });
  const expectedId = idText.trim();
  const manifest = JSON.parse(manifestText);
  const pkg = JSON.parse(packageText);
  requireSmoke(manifest.manifest_version === 3 && /^\d+(?:\.\d+){1,3}$/u.test(pkg.version)
    && manifest.version === pkg.version, 'Built manifest does not match the Chromium package version.');
  requireSmoke(typeof manifest.key === 'string' && /^[a-p]{32}$/u.test(expectedId),
    'The built manifest or pinned Chromium ID is missing its identity.');
  const keyId = createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex').slice(0, 32)
    .replace(/[0-9a-f]/gu, digit => String.fromCharCode(97 + Number.parseInt(digit, 16)));
  requireSmoke(keyId === expectedId, 'Built manifest key does not match the pinned Chromium ID.');

  const parent = await realpath(tmpdir());
  const profile = await mkdtemp(join(parent, 'nrr-browser-smoke-'));
  let cdp;
  let report;
  try {
    cdp = cdpPipe(launch(executable, profile));
    const { product } = await cdp.call('Browser.getVersion');
    const { id } = await cdp.call('Extensions.loadUnpacked', { path: extension });
    requireSmoke(id === expectedId, 'Browser loaded a different extension than the pinned Chromium ID.');
    const origin = 'chrome-extension://' + expectedId;
    const options = await openPage(cdp, origin + '/ui/options.html', 'options',
      'document.querySelector("#extension-version")?.textContent === ' + JSON.stringify(pkg.version)
      + ' && Boolean(document.querySelector("#global-form"))');
    await checkPage(cdp, options, expectedId, pkg.version, 'Options');
    const popup = await openPage(cdp, origin + '/ui/popup.html', 'popup',
      'Boolean(document.querySelector("#open-options")?.textContent && document.querySelector("#webrtc-state")?.textContent)');
    await checkPage(cdp, popup, expectedId, pkg.version, 'Popup');
    const named = process.env.NRR_TEST_NAMED === '1';
    if (named) {
      const { namedSiteFlow } = await import('./named-site-flow.mjs');
      const result = await evaluate(cdp, options, '(' + namedSiteFlow.toString() + ')()');
      requireSmoke(result === 'linked', 'Named profiles: ' + result);
    }
    requireSmoke(/^[A-Za-z][A-Za-z ._-]*\/\d+(?:\.\d+){0,4}$/u.test(product), 'Browser did not report a product/version.');
    report = { ok: true, browser: product, extensionId: expectedId, version: pkg.version,
      options: true, popup: true, optionalPermissionsGranted: false, ...(named && { namedProfiles: true }) };
  } finally {
    if (cdp) await cdp.stop();
    if (await realpath(profile) === profile && dirname(profile) === parent) {
      await rm(profile, { recursive: true, force: true, maxRetries: 5 })
        .catch(() => { throw new Error('The temporary smoke profile could not be removed.'); });
    } else {
      throw new Error('The temporary smoke profile path changed. Cleanup was skipped.');
    }
  }
  console.log(JSON.stringify(report));
}

try {
  await main();
} catch (error) {
  process.exitCode = 1;
  console.error(error instanceof SyntaxError ? 'Invalid browser smoke manifest JSON.' : error.message);
}
