import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { createController, emptyState, buildLanguageRules, normalizeHost } from '../src/controller.js';

const resolveMode = (site, global, consent, route, capability) => {
  if (!capability) return 6;
  if ((site || global) !== 1 && !consent) return 4;
  if ((site || global) === 3 && !route) return 5;
  return site || global;
};

function harness(stored = undefined, overrides = {}, connection = null) {
  const calls = [];
  let current = stored === undefined ? {} : { profilesV1: structuredClone(stored) };
  const api = {
    runtime: {
      id: 'test-extension',
      getURL: path => `moz-extension://test-extension/${path}`,
    },
    storage: { local: {
      get: async key => { calls.push(['storage.get', key]); return structuredClone(current); },
      set: async value => { calls.push(['storage.set', structuredClone(value)]); current = structuredClone(value); },
    } },
    permissions: { contains: async () => true },
    declarativeNetRequest: {
      getDynamicRules: async () => { calls.push(['rules.get']); return []; },
      updateDynamicRules: async change => { calls.push(['rules.update', change]); },
    },
    ...overrides,
  };
  return {
    controller: createController(api, resolveMode, { webRtc: true }, connection), calls,
    readStored: () => structuredClone(current.profilesV1),
    sender: { id: 'test-extension', url: 'moz-extension://test-extension/ui/popup.html' },
  };
}

const getState = { type: 'getState' };

test('one opt-in applies the additional default and respects more specific and local rules', async () => {
  const updates = [];
  let session = [];
  let local = [];
  let policy = {
    language: { state: 'configured', value: 'fr-CA' },
    siteRules: { revision: 'rules-1', defaultRoute: 'secondary', omitted: 0,
      primary: [{ kind: 'suffix', host: 'example.com' }, { kind: 'exact', host: 'equal.example.net' }],
      secondary: [{ kind: 'exact', host: 'orders.example.com' }, { kind: 'exact', host: 'equal.example.net' }] },
  };
  const h = harness(undefined, {
    declarativeNetRequest: {
      getDynamicRules: async () => local,
      updateDynamicRules: async ({ addRules }) => { local = addRules; },
      getSessionRules: async () => session,
      updateSessionRules: async ({ addRules }) => { session = addRules; updates.push(addRules); },
    },
  }, { status: () => 'host-responded-unverified', secondaryPolicy: () => policy });
  const apply = { type: 'setRegionalProfile', enabled: true, baseRevision: 0 };
  const languageAt = host => [...session, ...local]
    .filter(rule => new RegExp(rule.condition.regexFilter).test(`https://${host}/`))
    .sort((a, b) => b.priority - a.priority)[0]?.action.requestHeaders?.[0]?.value;
  await assert.rejects(h.controller.handle(apply, h.sender), /consent_required/);
  assert.equal(updates.length, 0);
  await h.controller.handle({ ...apply, confirmed: true }, h.sender);
  assert.equal(languageAt('unmatched.example.net'), 'fr-CA');
  assert.equal(languageAt('orders.example.com'), 'fr-CA');
  assert.equal(languageAt('forum.example.com'), undefined);
  assert.equal(languageAt('equal.example.net'), undefined);
  await h.controller.handle({ ...saveProfile(1), profile: {
    host: 'orders.example.com', includeSubdomains: false, languageMode: 'manual', language: 'ja',
  } }, h.sender);
  assert.equal(languageAt('orders.example.com'), 'ja');
  await h.controller.handle({ type: 'deleteProfile', host: 'orders.example.com', confirmed: true, baseRevision: 2 }, h.sender);
  assert.equal(languageAt('orders.example.com'), 'fr-CA');
  policy = { ...policy, siteRules: { ...policy.siteRules, defaultRoute: 'primary' } };
  await h.controller.syncRegionalProfile();
  assert.equal(languageAt('unmatched.example.net'), undefined);
  assert.equal(languageAt('orders.example.com'), 'fr-CA');
  policy = null;
  await h.controller.syncRegionalProfile();
  assert.deepEqual(session, []);
});

test('mixed rules use only service-confirmed hosts after explicit consent', async () => {
  let session = [];
  let decisions = [];
  let mixedPolicy = {
    language: { state: 'configured', value: 'fr-CA' },
    siteRules: { revision: 'rules-mixed', primary: [], secondary: [], omitted: 1 },
  };
  const h = harness({ ...emptyState(), regionalEnabled: true }, {
    declarativeNetRequest: {
      getDynamicRules: async () => [],
      updateDynamicRules: async () => {},
      getSessionRules: async () => session,
      updateSessionRules: async ({ addRules }) => { session = addRules; },
    },
  }, {
    status: () => 'host-responded-unverified',
    secondaryPolicy: () => mixedPolicy,
    sitePolicy: async host => {
      decisions.push(host);
      return { ...mixedPolicy, siteDecision: host === 'order.example' ? 'secondary' : 'unknown' };
    },
  });
  await h.controller.trackSite(1, 'https://order.example/private?q=secret');
  await h.controller.trackSite(2, 'https://other.example/');
  assert.deepEqual(decisions, []);
  await h.controller.handle({ type: 'setRegionalProfile', enabled: true, baseRevision: 0, confirmed: true }, h.sender);
  await h.controller.refreshSites();
  assert.deepEqual(decisions, ['order.example', 'other.example']);
  assert.equal(session.length, 1);
  const expression = new RegExp(session[0].condition.regexFilter);
  assert.ok(expression.test('https://order.example/'));
  assert.ok(!expression.test('https://other.example/'));
  mixedPolicy = null;
  await h.controller.resetSiteDecisions();
  assert.deepEqual(session, []);
});

test('native reports are shown as assertions and never modify local browser settings', async () => {
  const states = { language: 'supported', timezone: 'unknown', webrtc: 'applied' };
  const unknown = { state: 'unknown', source: 'unknown', inheritance: 'unknown' };
  const settings = { version: 1, language: unknown, timezone: unknown, webrtc: unknown };
  const checkedAt = Date.now();
  const connection = {
    connect: async () => {},
    status: () => 'host-responded-unverified',
    capabilityStates: () => states,
    browserSettings: () => settings,
    serviceCheck: () => ({ status: 'negotiated', checkedAt }),
  };
  const h = harness(undefined, {}, connection);
  const { intent } = await h.controller.handle({ type: 'beginConnectNrr', confirmed: true }, h.sender);
  const connected = await h.controller.handle({ type: 'connectNrr', confirmed: true, intent }, h.sender);
  const status = await h.controller.handle({ type: 'getIntegration' }, h.sender);
  const state = await h.controller.handle(getState, h.sender);
  for (const reply of [connected, status, state]) {
    assert.deepEqual(reply.nrrCapabilityStates, states);
    assert.deepEqual(reply.nrrBrowserSettings, settings);
    assert.equal(reply.nrrServiceStatus, 'negotiated');
    assert.equal(reply.nrrServiceCheckedAt, checkedAt);
  }
  assert.deepEqual(state.capabilities, { language: true, timezone: false, route: false, webRtc: true });
  assert.deepEqual(state.state, emptyState());
  assert.deepEqual(h.calls, [['storage.get', 'profilesV1'], ['storage.get', 'profilesV1']]);
});

test('a denied native permission cannot start the local application', async () => {
  let starts = 0;
  const connection = { connect: async () => { starts += 1; }, status: () => 'disconnected' };
  const h = harness(undefined, { permissions: { contains: async () => false } }, connection);
  await assert.rejects(h.controller.handle({ type: 'connectNrr', confirmed: true }, h.sender), /permission_required/);
  assert.equal(starts, 0);
});

test('a stalled native host cannot block local profile reads', async () => {
  let release;
  const connection = {
    connect: () => new Promise(resolve => { release = resolve; }),
    status: () => 'connecting',
  };
  const h = harness(undefined, {}, connection);
  const { intent } = await h.controller.handle({ type: 'beginConnectNrr', confirmed: true }, h.sender);
  const connect = h.controller.handle({ type: 'connectNrr', confirmed: true, intent }, h.sender);
  await new Promise(resolve => setTimeout(resolve, 0));
  const read = h.controller.handle(getState, h.sender);
  const result = await Promise.race([read.then(() => 'read'), new Promise(resolve => setTimeout(() => resolve('blocked'), 100))]);
  release();
  await connect;
  assert.equal(result, 'read');
});

const saveProfile = (baseRevision = 0) => ({
  type: 'saveProfile', baseRevision, confirmed: true,
  profile: { host: 'example.com', includeSubdomains: false, languageMode: 'manual', language: 'fr' },
});

test('reading on first open never writes storage or touches browser rules', async () => {
  const h = harness();
  const result = await h.controller.handle(getState, h.sender);

  assert.equal(result.ok, true);
  assert.deepEqual(result.state, emptyState());
  assert.deepEqual(h.calls, [['storage.get', 'profilesV1']]);
});

test('a stale revision cannot change persisted state or browser settings', async () => {
  const state = emptyState();
  state.revision = 8;
  const h = harness(state);

  await assert.rejects(h.controller.handle(saveProfile(7), h.sender), /conflict/);
  assert.deepEqual(h.readStored(), state);
  assert.deepEqual(h.calls, [['storage.get', 'profilesV1']]);
});

test('declined host access leaves the requested revision and dynamic rules untouched', async () => {
  const h = harness(undefined, { permissions: { contains: async () => false } });

  await assert.rejects(h.controller.handle(saveProfile(), h.sender), /permission_required/);
  assert.equal(h.readStored(), undefined);
  assert.deepEqual(h.calls, [['storage.get', 'profilesV1']]);
});

test('malformed persisted state fails closed without repair writes', async () => {
  const h = harness({ ...emptyState(), profiles: Array.from({ length: 101 }, () => ({})) });

  await assert.rejects(h.controller.handle(getState, h.sender), /storage_corrupt/);
  assert.deepEqual(h.calls, [['storage.get', 'profilesV1']]);
});

test('an interrupted apply leaves a recoverable pending revision', async () => {
  const h = harness(undefined, { declarativeNetRequest: {
    getDynamicRules: async () => [],
    updateDynamicRules: async () => { throw new Error('browser rejected rules'); },
  } });

  await assert.rejects(h.controller.handle(saveProfile(), h.sender), /apply_failed/);
  assert.equal(h.readStored().revision, 1);
  assert.equal(h.readStored().pending, true);
});

test('an untrusted sender cannot even read extension state', async () => {
  const h = harness();
  const attacker = { ...h.sender, url: 'https://attacker.example/' };

  await assert.rejects(h.controller.handle(getState, attacker), /untrusted_sender/);
  assert.deepEqual(h.calls, []);
});

test('the exact extension options page remains trusted when opened in a tab', async () => {
  const h = harness();
  const optionsSender = {
    id: h.sender.id,
    url: 'moz-extension://test-extension/ui/options.html',
    tab: { id: 17 },
  };

  assert.equal((await h.controller.handle(getState, optionsSender)).ok, true);
});

test('opening the Sites section from the popup allows it to load profiles', async () => {
  const h = harness();
  const options = 'moz-extension://test-extension/ui/options.html';
  assert.equal((await h.controller.handle(getState, { ...h.sender, url: `${options}#site-profiles` })).ok, true);
  await assert.rejects(h.controller.handle(getState, { ...h.sender, url: `${options}.bak#site-profiles` }), /untrusted_sender/);
});

test('a site can be prepared before visiting it, edited and returned to inheritance', async () => {
  const h = harness();
  const sender = { ...h.sender, url: 'moz-extension://test-extension/ui/options.html#site-profiles' };
  const first = saveProfile();
  await h.controller.handle(first, sender);
  assert.deepEqual((await h.controller.handle(getState, sender)).state.profiles, [first.profile]);

  const edited = { ...first.profile, language: 'en-GB' };
  await h.controller.handle({ ...first, baseRevision: 1, profile: edited }, sender);
  assert.deepEqual((await h.controller.handle(getState, sender)).state.profiles, [edited]);
  const updates = () => h.calls.filter(([name]) => name === 'rules.update').map(([, change]) => change.addRules);
  assert.equal(updates().at(-1)[0].action.requestHeaders[0].value, 'en-GB');

  await h.controller.handle({ type: 'deleteProfile', host: edited.host, baseRevision: 2, confirmed: true }, sender);
  assert.deepEqual((await h.controller.handle(getState, sender)).state.profiles, []);
  assert.deepEqual(updates().at(-1), []);
});

test('host normalization rejects URL syntax and non-host input', () => {
  assert.equal(normalizeHost('Example.COM.'), 'example.com');
  for (const value of ['https://example.com', 'user@example.com', 'a..b', '-bad.example', 'a/b']) {
    assert.throws(() => normalizeHost(value), /invalid_host/);
  }
});

test('manual language rules are scoped to the configured hostname', () => {
  const state = emptyState();
  state.global = { languageMode: 'system', language: 'en' };
  state.profiles = [{ host: 'example.com', includeSubdomains: true, languageMode: 'manual', language: 'fr' }];

  const rules = buildLanguageRules(state, resolveMode);
  assert.equal(rules.length, 1);
  assert.match(rules[0].condition.regexFilter, /\(\?:\[a-z0-9-\]\+\\\.\)\*example\\\.com/);
  assert.equal(rules[0].action.requestHeaders[0].value, 'fr');
});

test('route language rules use the connected NRR regional profile', () => {
  const state = emptyState();
  state.global = { languageMode: 'system', language: 'en' };
  state.profiles = [{ host: 'example.com', includeSubdomains: false, languageMode: 'route', language: 'en' }];

  const rules = buildLanguageRules(state, resolveMode, 'fr-CA');
  assert.equal(rules.length, 1);
  assert.equal(rules[0].action.requestHeaders[0].value, 'fr-CA');
});

test('route language remains unavailable without a connected regional profile', () => {
  const state = emptyState();
  state.global = { languageMode: 'system', language: 'en' };
  state.profiles = [{ host: 'example.com', includeSubdomains: false, languageMode: 'route', language: 'en' }];

  assert.throws(() => buildLanguageRules(state, resolveMode), /route_unavailable/);
});

test('saving a route site profile reads the language from the connected NRR policy', async () => {
  const connection = {
    status: () => 'host-responded-unverified',
    secondaryPolicy: () => ({ language: { state: 'configured', value: 'de-DE' } }),
  };
  const h = harness(undefined, {}, connection);
  const reply = await h.controller.handle({
    type: 'saveProfile',
    baseRevision: 0,
    confirmed: true,
    profile: { host: 'example.com', includeSubdomains: false, languageMode: 'route', language: '' },
  }, h.sender);

  assert.deepEqual(reply, { ok: true });
  const update = h.calls.find(([name]) => name === 'rules.update');
  assert.equal(update[1].addRules[0].action.requestHeaders[0].value, 'de-DE');
});

test('host matching accepts a trailing dot and explicit port without matching lookalikes', () => {
  const state = emptyState();
  state.profiles = [{ host: 'example.com', includeSubdomains: false, languageMode: 'manual', language: 'fr' }];
  const rule = buildLanguageRules(state, resolveMode)[0];
  const matches = new RegExp(rule.condition.regexFilter);

  for (const url of ['https://example.com/', 'https://example.com./', 'https://example.com:443/']) {
    assert.match(url, matches);
  }
  for (const url of ['https://example.com.evil/', 'https://notexample.com/']) {
    assert.doesNotMatch(url, matches);
  }
  assert.ok(rule.condition.resourceTypes.includes('main_frame'));
});

test('an empty inactive language field does not block a system-mode site profile', async () => {
  const h = harness();
  const message = {
    type: 'saveProfile', baseRevision: 0, confirmed: true,
    profile: { host: 'example.com', includeSubdomains: false, languageMode: 'system', language: '' },
  };

  assert.deepEqual(await h.controller.handle(message, h.sender), { ok: true });
});

test('saving a site profile does not rewrite an already-owned WebRTC setting', async () => {
  const state = emptyState();
  state.webRtc = { owned: true, enabled: true };
  const writes = [];
  const setting = {
    get: async () => ({ value: 'disable_non_proxied_udp', levelOfControl: 'controlled_by_this_extension' }),
    set: async value => writes.push(['set', value]),
    clear: async value => writes.push(['clear', value]),
  };
  const h = harness(state, { privacy: { network: { webRTCIPHandlingPolicy: setting } } });

  await h.controller.handle(saveProfile(0), h.sender);
  assert.deepEqual(writes, []);
});

test('releasing WebRTC never clears a value changed by another controller', async () => {
  const state = emptyState();
  state.webRtc = { owned: true, enabled: false };
  state.pending = true;
  state.pendingWebRtc = true;
  const writes = [];
  const setting = {
    get: async () => ({ value: 'default_public_interface_only', levelOfControl: 'controllable_by_this_extension' }),
    set: async value => writes.push(['set', value]),
    clear: async value => writes.push(['clear', value]),
  };
  const h = harness(state, { privacy: { network: { webRTCIPHandlingPolicy: setting } } });

  await h.controller.recover();
  assert.deepEqual(writes, []);
  assert.equal(h.readStored().webRtc.owned, false);
});

test('a failed pending recovery leaves read-only settings access usable', async () => {
  const state = emptyState();
  state.pending = true;
  state.pendingWebRtc = true;
  state.webRtc.enabled = true;
  const h = harness(state, { permissions: { contains: async () => false } });

  await assert.rejects(h.controller.recover(), /permission_required/);
  const result = await h.controller.handle(getState, h.sender);
  assert.equal(result.ok, true);
  assert.equal(result.state.pending, true);
});

test('restoring WebRTC works while revoked host access blocks a separate language retry', async () => {
  const state = emptyState();
  state.global = { languageMode: 'manual', language: 'fr' };
  state.webRtc = { owned: true, enabled: true };
  state.pending = true;
  state.pendingLanguage = true;
  const writes = [];
  const h = harness(state, {
    permissions: { contains: async ({ origins }) => !origins },
    privacy: { network: { webRTCIPHandlingPolicy: {
      get: async () => ({ value: 'disable_non_proxied_udp', levelOfControl: 'controlled_by_this_extension' }),
      set: async value => writes.push(['set', value]),
      clear: async value => writes.push(['clear', value]),
    } } },
  });

  await h.controller.handle({ type: 'setWebRtc', baseRevision: 0, confirmed: true, enabled: false }, h.sender);
  assert.deepEqual(writes, [['clear', { scope: 'regular' }]]);
  assert.equal(h.readStored().pendingLanguage, true);
});

test('English and Russian catalogs contain every static UI translation key', async () => {
  const root = new URL('../src/', import.meta.url);
  const [english, russian] = await Promise.all(['en', 'ru'].map(async locale => JSON.parse(
    await readFile(new URL(`_locales/${locale}/messages.json`, root), 'utf8'),
  )));
  assert.deepEqual(Object.keys(russian).sort(), Object.keys(english).sort());

  const files = await readdir(new URL('ui/', root));
  const sources = await Promise.all(files
    .filter(name => name.endsWith('.js') || name.endsWith('.html'))
    .map(name => readFile(new URL(`ui/${name}`, root), 'utf8')));
  const keys = new Set();
  for (const source of sources) {
    for (const match of source.matchAll(/\btr\(\s*['"]([^'"]+)['"]/gu)) keys.add(match[1]);
    for (const match of source.matchAll(/\bdata-i18n=['"]([^'"]+)['"]/gu)) keys.add(match[1]);
    for (const match of source.matchAll(/\bdata-title=['"]([^'"]+)['"]/gu)) keys.add(match[1]);
  }
  for (const key of keys) assert.ok(english[key], `missing locale key: ${key}`);
});

test('the release WASM policy export is linked and drives the controller rules', async () => {
  const bytes = await readFile(new URL('../policy/target/wasm32-unknown-unknown/release/nrr_browser_policy.wasm', import.meta.url));
  const { instance } = await WebAssembly.instantiate(bytes);
  const resolve = instance.exports.resolve_mode;
  assert.equal(typeof resolve, 'function');
  assert.equal(resolve(2, 1, 0, 0, 1), 4);
  assert.equal(resolve(3, 1, 1, 0, 1), 5);
  assert.equal(resolve(2, 1, 1, 0, 1), 2);

  const state = emptyState();
  state.profiles = [{ host: 'example.com', includeSubdomains: false, languageMode: 'manual', language: 'fr' }];
  assert.equal(buildLanguageRules(state, resolve)[0].action.requestHeaders[0].value, 'fr');
});
