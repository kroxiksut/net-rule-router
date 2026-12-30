import assert from 'node:assert/strict';
import test from 'node:test';
import { access, readFile } from 'node:fs/promises';
import { siteTimezone, siteTimezoneEditor, siteTimezoneStatus } from '../src/site-timezone.js';
import { siteSummary } from '../src/ui/site-summary.js';

const host = 'calendar.example';
const timezone = 'America/Toronto';

test('built packages include the zone names returned by both Firefox and Chromium', async () => {
  const dist = new URL('../dist/', import.meta.url);
  const names = [
    'Africa/Asmara', 'Africa/Asmera', 'America/Atikokan', 'America/Coral_Harbour',
    'America/Indiana/Indianapolis', 'America/Indianapolis', 'America/Kentucky/Louisville', 'America/Louisville',
    ...['Buenos_Aires', 'Catamarca', 'Cordoba', 'Jujuy', 'Mendoza'].flatMap(city =>
      ['America/' + city, 'America/Argentina/' + city]),
  ];
  for (const target of ['firefox', 'chromium']) {
    for (const name of names) {
      await access(new URL(target + '/timezones/' + name.replaceAll('/', '--') + '.js', dist));
    }
  }
});

test('a browser accepting metadata for a missing package file cannot report a working override', async t => {
  const { api, registration } = browser();
  await siteTimezone(api, host, timezone);
  api.runtime.getURL = path => 'moz-extension://example/' + path;
  t.mock.method(globalThis, 'fetch', async () => ({ ok: false }));
  const status = await siteTimezoneStatus(api, [{ host, timezone }]);
  assert.deepEqual(status.registeredHosts, []);
  await assert.rejects(siteTimezone(api, host, 'Asia/Tokyo'), /timezone_file_unavailable/u);
  assert.equal(registration().js[0], 'timezones/America--Toronto.js');
  await siteTimezone(api, host, null);
  assert.equal(registration(), undefined);
});

function browser() {
  const entries = new Map([['another-feature', { id: 'another-feature' }]]);
  const write = async scripts => {
    for (const script of scripts) entries.set(script.id, structuredClone(script));
  };
  const api = {
    runtime: { getManifest: () => ({ permissions: ['scripting'] }), getURL: path => 'data:text/plain,' + path },
    permissions: { contains: async ({ origins }) => origins[0] === '*://calendar.example/*' },
    scripting: {
      getRegisteredContentScripts: async () => [...entries.values()],
      registerContentScripts: write, updateContentScripts: write,
      unregisterContentScripts: async ({ ids }) => ids.forEach(id => entries.delete(id)),
    },
  };
  return { api, entries, registration: () => [...entries.values()].find(s => s.id.startsWith('nrr-timezone-')) };
}

test('a saved zone reaches only the exact top document and inheritance removes only its script', async () => {
  const { api, entries, registration } = browser();
  await siteTimezone(api, host, timezone);
  const script = registration();
  assert.deepEqual(script.matches, ['*://calendar.example/*']);
  assert.equal(script.world, 'MAIN');
  assert.equal(script.runAt, 'document_start');
  assert.equal(script.allFrames, false);
  assert.equal(script.js.length, 1);
  assert.match(script.js[0], /^timezones\/[\w+-]+\.js$/u);
  assert.deepEqual((await siteTimezoneStatus(api, [{ host, timezone }])).registeredHosts, [host]);
  await siteTimezone(api, host, 'Asia/Tokyo');
  assert.notDeepEqual(registration().js, script.js);
  assert.deepEqual((await siteTimezoneStatus(api, [{ host, timezone }])).registeredHosts, []);
  await siteTimezone(api, host, null);
  assert.deepEqual([...entries.keys()], ['another-feature']);
});

test('a browser ignoring MAIN cannot claim success or leave a useless script', async () => {
  const { api, entries } = browser();
  api.scripting.registerContentScripts = async ([script]) => entries.set(script.id, { ...script, world: 'ISOLATED' });
  await assert.rejects(siteTimezone(api, host, timezone), /timezone_registration_failed/u);
  assert.deepEqual([...entries.keys()], ['another-feature']);
});

test('changing a site scope or zone keeps the packaged script persistent', async () => {
  const { api, registration, entries } = browser();
  api.scripting.updateContentScripts = async ([script]) => {
    entries.set(script.id, { ...script, persistAcrossSessions: script.persistAcrossSessions ?? false });
  };
  const edit = await siteTimezoneEditor(api);
  await edit(host, timezone);
  await edit(host, timezone, true);
  assert.equal(registration().allFrames, true);
  assert.equal(registration().persistAcrossSessions, true);
  await edit(host, 'Asia/Tokyo', true);
  assert.deepEqual(registration().js, ['extended/timezones/Asia--Tokyo.js']);
  assert.equal(registration().persistAcrossSessions, true);
});

test('revoking site access does not leave an active registration behind', async () => {
  const { api, entries } = browser();
  await siteTimezone(api, host, timezone);
  api.permissions.contains = async () => false;
  await assert.rejects(siteTimezone(api, host, timezone), /permission_required/u);
  assert.deepEqual([...entries.keys()], ['another-feature']);
});

test('a browser that keeps the script after deletion cannot report inheritance', async () => {
  const { api } = browser();
  await siteTimezone(api, host, timezone);
  api.scripting.unregisterContentScripts = async () => {};
  await assert.rejects(siteTimezone(api, host, null), /timezone_registration_failed/u);
});

test('a failed access check cannot promise inheritance from an unsupported regional script', async () => {
  const { api } = browser();
  api.scripting.getRegisteredContentScripts = async () => { throw new Error('unavailable'); };
  const summary = siteSummary(host, {
    localTimezones: await siteTimezoneStatus(api, []),
    state: { regionalEnabled: true, global: { languageMode: 'system' }, profiles: [] },
    integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
    nrrSecondaryPolicy: { channel: 'secondary', timezone: { state: 'configured', value: timezone },
      siteRules: { defaultRoute: 'secondary', primary: [], secondary: [] } },
  });
  assert.equal(summary.timezone.source, 'browser');
  assert.equal(summary.timezone.status, 'unavailable');
});

test('both manifests use scripting without declaring userScripts', async () => {
  for (const browser of ['chromium', 'firefox']) {
    const manifest = JSON.parse(await readFile(new URL(`../manifests/${browser}.json`, import.meta.url), 'utf8'));
    assert.ok(manifest.permissions.includes('scripting'));
    assert.ok(![...manifest.permissions, ...manifest.optional_permissions].includes('userScripts'), browser);
  }
});

test('every browser applies the same packaged extended scope with user scripts turned off', async t => {
  const { api, registration } = browser();
  let userScriptsReads = 0;
  // When the old manifest is installed Chrome hides this API until opt-in.
  const manifest = JSON.parse(await readFile(new URL('../manifests/chromium.json', import.meta.url), 'utf8'));
  api.runtime.getManifest = () => manifest;
  Object.defineProperty(api, 'userScripts', { get() {
    userScriptsReads++;
    throw new Error('user declined');
  } });
  let agent = 'Chrome/150';
  t.mock.getter(globalThis, 'navigator', () => ({ userAgent: agent }));
  for (agent of ['Chrome/150', 'Chrome/150 Edg/150', 'Chrome/150 YaBrowser/26.11', 'Firefox/150']) {
    const edit = await siteTimezoneEditor(api);
    await edit(host, timezone, true);
    assert.equal(registration().world, 'MAIN');
    assert.equal(registration().allFrames, true);
    assert.deepEqual(registration().js, ['extended/timezones/America--Toronto.js']);
    await edit(host, null);
    assert.equal(registration(), undefined);
  }
  assert.equal(userScriptsReads, 0);
});
