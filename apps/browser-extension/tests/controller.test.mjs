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
  const restart = () => createController(api, resolveMode, { webRtc: true }, connection);
  return {
    controller: restart(), calls, restart,
    readStored: () => structuredClone(current.profilesV1),
    sender: { id: 'test-extension', url: 'moz-extension://test-extension/ui/popup.html' },
  };
}

const getState = { type: 'getState' };

test('reload and one re-grant restore permitted saved language rules without rewriting preferences', async () => {
  const manual = { host: 'localhost', includeSubdomains: false, languageMode: 'manual', language: 'ja' };
  const denied = { ...manual, host: 'denied.example.com', language: 'fr' };
  const system = { host: 'system.example.com', includeSubdomains: false, languageMode: 'system', language: 'en' };
  const unrelated = { id: 1, priority: 1, action: { type: 'block' }, condition: { urlFilter: 'example.invalid' } };
  const grants = new Set([`*://${system.host}/*`]);
  const rules = new Map([[unrelated.id, unrelated]]);
  let updates = 0;
  const state = { ...emptyState(), revision: 12, profiles: [manual, denied, system] };
  const h = harness(state, {
    permissions: { contains: async ({ origins }) => origins?.every(origin => grants.has(origin)) ?? false },
    declarativeNetRequest: {
      getDynamicRules: async () => [...rules.values()],
      updateDynamicRules: async ({ removeRuleIds, addRules }) => {
        updates++;
        for (const id of removeRuleIds) rules.delete(id);
        for (const rule of addRules) rules.set(rule.id, rule);
      },
    },
  });
  const current = hostname => [...rules.values()].find(rule => rule.condition.regexFilter?.includes(hostname));
  const restarting = h.restart();
  await restarting.recover();
  assert.equal(current(manual.host), undefined);
  assert.equal(current('denied'), undefined);
  const origin = `*://${manual.host}/*`;
  grants.add(origin);
  await restarting.permissionsChanged({ origins: [origin] }, false);
  assert.equal(current(manual.host)?.action.requestHeaders[0].value, 'ja');
  assert.equal(current('system')?.action.type, 'allow');
  assert.equal(current('denied'), undefined);
  assert.equal(rules.get(unrelated.id), unrelated);
  const afterGrant = updates;
  await restarting.permissionsChanged({ origins: [origin] }, false);
  await h.restart().recover();
  assert.equal(updates, afterGrant);
  grants.delete(origin);
  await restarting.permissionsChanged({ origins: [origin] }, true);
  assert.equal(current(manual.host), undefined);
  assert.equal(current('system')?.action.type, 'allow');
  assert.deepEqual(h.readStored(), state);
});

test('a broad site re-grant refreshes an approved regional connection immediately with native access intact', async () => {
  for (const [consent, native, expected] of [[true, true, 1], [false, true, 0], [true, false, 0]]) {
    let connects = 0;
    const state = { ...emptyState(), regionalEnabled: true, regionalHostConsent: consent };
    const h = harness(state, {
      permissions: { contains: async ({ permissions }) => !permissions?.includes('nativeMessaging') || native },
    }, {
      connect: async () => { connects++; },
      disconnect() {},
      status: () => 'disconnected',
      secondaryPolicy: () => null,
    });
    await h.controller.permissionsChanged({ origins: ['*://*/*'] }, false);
    assert.equal(connects, expected, `consent=${consent}, native=${native}`);
    assert.deepEqual(h.readStored(), state);
  }
});

test('named exceptions survive NRR disconnect and independently return to the current connection', async () => {
  let local = [];
  let session = [];
  const hosts = ['orders.example.com', 'forum.example.com'];
  const rules = { revision: 'r1', defaultRoute: 'primary', omitted: 0,
    primary: [{ kind: 'suffix', host: 'example.com' }], secondary: [{ kind: 'exact', host: hosts[0] }] };
  let policy = { language: { state: 'configured', value: 'fr-CA' }, siteRules: rules };
  const h = harness(undefined, {
    declarativeNetRequest: {
      getDynamicRules: async () => local,
      updateDynamicRules: async ({ addRules }) => { local = addRules; },
      getSessionRules: async () => session,
      updateSessionRules: async ({ addRules }) => { session = addRules; },
    },
  }, { status: () => 'host-responded-unverified', secondaryPolicy: () => policy });
  const send = (type, data) => h.controller.handle({ type, ...data, confirmed: true,
    baseRevision: h.readStored()?.revision ?? 0 }, h.sender);
  const languages = () => hosts.map(host => [...session, ...local]
    .filter(rule => new RegExp(rule.condition.regexFilter).test(`https://${host}/`))
    .sort((a, b) => b.priority - a.priority)[0]?.action.requestHeaders?.[0]?.value);
  await send('setRegionalProfile', { enabled: true });
  assert.deepEqual(languages(), ['fr-CA', undefined]);
  const { id } = await send('saveNamedProfile', { profile: { name: 'Berlin', languageMode: 'manual', language: 'de' } });
  await send('assignNamedProfile', { id, hosts });
  assert.deepEqual(languages(), ['de', 'de']);
  policy = null;
  await h.controller.syncRegionalProfile();
  assert.deepEqual(languages(), ['de', 'de']);
  await send('deleteSiteOverrides', { host: hosts[0] });
  assert.deepEqual(languages(), [undefined, 'de']);
  policy = { language: { state: 'configured', value: 'it' }, siteRules: { ...rules, revision: 'r2' } };
  await h.controller.syncRegionalProfile();
  assert.deepEqual(languages(), ['it', 'de']);
  await send('deleteSiteOverrides', { host: hosts[1] });
  assert.deepEqual(languages(), ['it', undefined]);
});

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

test('disabling during background preparation stops later requests and late registration', async () => {
  const policy = { language: { state: 'configured', value: 'fr-CA' },
    siteRules: { revision: 'r1', primary: [], omitted: 1,
      secondary: Array.from({ length: 10 }, (_, i) => ({ kind: 'exact', host: 'shop' + i + '.example' })) } };
  const sent = [];
  const started = Promise.withResolvers();
  const held = Promise.withResolvers();
  const installed = [];
  const h = harness({ ...emptyState(), regionalEnabled: true, regionalHostConsent: true, regionalPrepare: true }, {
    declarativeNetRequest: {
      getSessionRules: async () => [],
      updateSessionRules: async ({ addRules }) => installed.push(...addRules),
    },
  }, {
    status: () => 'host-responded-unverified',
    secondaryPolicy: () => policy, connect: async () => {},
    sitePolicy: async host => {
      sent.push(host);
      if (sent.length === 4) started.resolve();
      await held.promise;
      return { ...policy, siteDecision: 'secondary' };
    },
  });
  const active = h.controller.refreshRegionalConnection();
  await started.promise;
  const stop = h.controller.handle({ type: 'setRegionalProfile', enabled: false, confirmed: true, baseRevision: 0 }, h.sender);
  await new Promise(resolve => setImmediate(resolve));
  held.resolve();
  await Promise.all([stop, active]);
  assert.equal(sent.length, 4);
  assert.equal(installed.length, 0);
});

test('revoking site access while a mixed batch is in flight stops disclosure of later hosts', async () => {
  const policy = { language: { state: 'configured', value: 'fr-CA' },
    siteRules: { revision: 'mixed', primary: [], secondary: [], omitted: 1 } };
  const sent = [];
  let allowed = true;
  const firstBatch = Promise.withResolvers();
  const hold = Promise.withResolvers();
  const h = harness({ ...emptyState(), regionalEnabled: true, regionalHostConsent: true }, {
    permissions: { contains: async () => allowed },
  }, {
    secondaryPolicy: () => policy,
    sitePolicy: async host => {
      sent.push(host);
      if (sent.length === 4) firstBatch.resolve();
      await hold.promise;
      return { ...policy, siteDecision: 'secondary' };
    },
  });
  for (let i = 0; i < 6; ++i) h.controller.trackSite(i, `https://site${i}.example/`, false);
  const pending = h.controller.refreshSites();
  await firstBatch.promise;
  allowed = false;
  await h.controller.resetSiteDecisions();
  hold.resolve();
  await pending;
  assert.deepEqual(sent, ['site0.example', 'site1.example', 'site2.example', 'site3.example']);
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

test('the local editor can save and reopen an underscore host accepted by NRR', async () => {
  const { readProfile, originsFor } = await import('../src/ui/common.js');
  const h = harness();
  const elements = {
    host: { value: ' _CoRP.test_.Example. ' }, languageMode: { value: 'manual' },
    language: { value: 'fr' }, includeSubdomains: { checked: false },
  };
  const profile = readProfile({ elements });
  assert.deepEqual(originsFor(profile), ['*://_corp.test_.example/*']);
  await h.controller.handle({ ...saveProfile(), profile }, h.sender);
  assert.deepEqual((await h.restart().handle(getState, h.sender)).state.profiles, [profile]);
  for (const host of ['_corp..example', '-_corp.example', '_corp-.example', '_'.repeat(64) + '.example']) {
    elements.host.value = host;
    assert.throws(() => readProfile({ elements }), /invalid_host/);
    assert.throws(() => normalizeHost(host), /invalid_host/);
  }
});

test('manual language rules are scoped to the configured hostname', () => {
  const state = emptyState();
  state.global = { languageMode: 'system', language: 'en' };
  state.profiles = [{ host: 'example.com', includeSubdomains: true, languageMode: 'manual', language: 'fr' }];

  const rules = buildLanguageRules(state, resolveMode);
  assert.equal(rules.length, 1);
  const match = new RegExp(rules[0].condition.regexFilter);
  assert.match('https://example.com/', match);
  assert.match('https://a-b.example.com/', match);
  assert.match('https://_corp.test_.example.com:8443/path', match);
  assert.doesNotMatch('https://_corp.notexample.com/', match);
  assert.doesNotMatch('https://_corp.example.com.other/', match);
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

const restricted = { value: 'disable_non_proxied_udp', levelOfControl: 'controlled_by_this_extension' };
const released = { value: 'default', levelOfControl: 'controllable_by_this_extension' };
const restoreWebRtc = { type: 'setWebRtc', baseRevision: 0, confirmed: true, enabled: false };
const releaseAndRevoke = { type: 'releaseWebRtcAndRevoke', baseRevision: 0, confirmed: true };

function webRtcHarness(setting, contains = async () => true, extra = {}) {
  const state = { ...emptyState(), webRtc: { owned: true, enabled: true }, ...extra };
  return harness(state, { permissions: { contains }, privacy: { network: { webRTCIPHandlingPolicy: setting } } });
}

test('WebRTC rejects unknown modes before changing the profile or its saved intent', async () => {
  let writes = 0;
  const h = webRtcHarness({ get: async () => restricted, set: async () => { writes++; } });
  await assert.rejects(h.controller.handle({
    type: 'setWebRtc', enabled: true, mode: 'site-only', confirmed: true, baseRevision: 0,
  }, h.sender), /invalid_request/);
  assert.equal(writes, 0);
  assert.equal(h.readStored().revision, 0);
});

test('WebRTC public interface mode survives restart, detects drift and releases only its own value', async () => {
  let current = released;
  const writes = [];
  const h = webRtcHarness({
    get: async () => current,
    set: async change => {
      writes.push(change);
      current = { ...restricted, value: change.value };
    },
    clear: async () => { current = released; },
  });
  await h.controller.handle({
    type: 'setWebRtc', enabled: true, mode: 'public', confirmed: true, baseRevision: 0,
  }, h.sender);
  assert.deepEqual(writes, [{ value: 'default_public_interface_only', scope: 'regular' }]);
  const restart = h.restart();
  const read = async () => (await restart.handle(getState, h.sender)).state.webRtc;
  assert.deepEqual(await read(), { enabled: true, owned: true, mode: 'public' });
  const saved = current;
  current = restricted;
  assert.equal((await read()).owned, false);
  current = saved;
  await restart.handle({ ...restoreWebRtc, baseRevision: 1 }, h.sender);
  assert.equal(current, released);
  assert.equal((await read()).enabled, false);
  assert.equal(writes.length, 1);
});

function revokeHarness(current = restricted) {
  const browser = { current, allowed: true, clears: 0, removals: [] };
  const state = { ...emptyState(), webRtc: { owned: true, enabled: true } };
  const h = harness(state, {
    privacy: { network: { webRTCIPHandlingPolicy: {
      get: async () => browser.current,
      clear: async args => {
        browser.clears++;
        assert.deepEqual(args, { scope: 'regular' });
        if (browser.current.levelOfControl === 'controlled_by_this_extension') browser.current = released;
        await browser.afterClear?.();
      },
    } } },
    permissions: {
      contains: async () => browser.allowed,
      remove: async request => {
        browser.removals.push({ request, before: h.readStored(), current: browser.current });
        if (browser.onRemove) return browser.onRemove();
        browser.allowed = false;
        return true;
      },
    },
  });
  const run = (baseRevision = 0) => h.controller.handle({ ...releaseAndRevoke, baseRevision }, h.sender);
  return { ...h, browser, run };
}

test('release and revoke checks the owner again if control changes while persisting release', async () => {
  let observed = restricted;
  let stored = { ...emptyState(), webRtc: { owned: true, enabled: true } };
  let removes = 0;
  const h = harness(undefined, {
    privacy: { network: { webRTCIPHandlingPolicy: {
      get: async () => observed,
      clear: async () => { observed = released; },
    } } },
    permissions: { contains: async () => !removes, remove: async () => { removes++; return true; } },
    storage: { local: {
      get: async () => ({ profilesV1: structuredClone(stored) }),
      set: async ({ profilesV1 }) => {
        stored = structuredClone(profilesV1);
        if (!stored.pendingWebRtc) observed = { ...restricted, value: 'default_public_interface_only' };
      },
    } },
  });
  await assert.rejects(h.controller.handle(releaseAndRevoke, h.sender), /conflict/);
  assert.equal(removes, 0);
  assert.equal(observed.value, 'default_public_interface_only');
});

test('release and revoke retry cannot clear a new restriction after the original was removed', async () => {
  const { browser, run, readStored } = revokeHarness();
  browser.onRemove = () => { throw new Error('denied'); };
  await assert.rejects(run(), /privacy_revoke_failed/);
  browser.current = restricted;
  browser.onRemove = null;
  await assert.rejects(run(readStored().revision), /conflict/);
  assert.equal(browser.clears, 1);
  assert.equal(browser.removals.length, 1);
  assert.equal(browser.allowed, true);
  assert.equal(readStored().pendingWebRtc, false);
});

test('release and revoke persists confirmed WebRTC removal before dropping only privacy', async () => {
  const { controller, sender, browser, run, readStored } = revokeHarness();
  await assert.rejects(controller.handle({ ...releaseAndRevoke, confirmed: false }, sender), /consent_required/);
  await assert.rejects(run(1), /conflict/);
  assert.equal(browser.clears, 0);
  assert.deepEqual(await run(), { ok: true });
  assert.equal(browser.allowed, false);
  assert.equal(browser.removals.length, 1);
  const [{ request, before, current }] = browser.removals;
  assert.deepEqual(request, { permissions: ['privacy'] });
  assert.deepEqual(current, released);
  assert.deepEqual(before.webRtc, { enabled: false, owned: false });
  assert.equal(before.pendingWebRtc, false);
  assert.deepEqual(await run(readStored().revision), { ok: true });
  assert.equal(browser.clears, 1);
  assert.equal(browser.removals.length, 1);
});

test('a higher-priority setting cannot resurrect our WebRTC restriction after release', async t => {
  for (const owner of ['controlled_by_other_extensions', 'not_controllable']) {
    for (const command of [restoreWebRtc, releaseAndRevoke]) {
      await t.test(owner + ' ' + command.type, async () => {
        const external = { levelOfControl: owner, value: 'default_public_interface_only' };
        let visible = external;
        let ours = restricted;
        let granted = true;
        const setting = {
          get: async () => visible ?? ours ?? released,
          clear: async ({ scope }) => {
            assert.equal(scope, 'regular');
            ours = null;
          },
        };
        const h = harness({ ...emptyState(), webRtc: { owned: true, enabled: true } }, {
          privacy: { network: { webRTCIPHandlingPolicy: setting } },
          permissions: { contains: async () => granted, remove: async () => {
            assert.equal(ours, null, 'permission lost before removing the hidden setting');
            granted = false;
            return true;
          } },
        });
        assert.deepEqual(await h.controller.handle(command, h.sender), { ok: true });
        assert.deepEqual(await setting.get(), external);
        assert.equal(granted, command === restoreWebRtc);
        visible = null;
        assert.deepEqual(await setting.get(), released);
        assert.equal(h.readStored().pendingWebRtc, false);
      });
    }
  }
});

test('a blocked clear behind another extension retains the permission and the removal request', async () => {
  const { browser, run, readStored } = revokeHarness({ ...restricted, levelOfControl: 'controlled_by_other_extensions' });
  browser.afterClear = () => { throw new Error('blocked'); };
  await assert.rejects(run(), /apply_failed/);
  assert.equal(browser.allowed, true);
  assert.equal(readStored().pendingWebRtc, true);
  assert.equal(browser.removals.length, 0);
});

test('release and revoke leaves policy, another extension and changed user defaults intact', async t => {
  for (const observed of [
    { ...restricted, levelOfControl: 'not_controllable' },
    { ...restricted, levelOfControl: 'controlled_by_other_extensions' },
    { ...released, value: 'default_public_interface_only' },
  ]) {
    await t.test(observed.levelOfControl, async () => {
      const { browser, run } = revokeHarness(observed);
      assert.deepEqual(await run(), { ok: true });
      assert.equal(browser.clears, observed.levelOfControl === 'controllable_by_this_extension' ? 0 : 1);
      assert.equal(browser.allowed, false);
      assert.deepEqual(browser.current, observed);
    });
  }
});

test('release and revoke keeps privacy when WebRTC ownership or permission is uncertain', async t => {
  for (const [label, change] of [
    ['clear did not take effect', browser => { browser.current = restricted; }],
    ['owner unknown', browser => { browser.current = { value: 'default' }; }],
    ['permission lost during clear', browser => { browser.allowed = false; }],
  ]) {
    await t.test(label, async () => {
      const { browser, run, readStored, restart } = revokeHarness();
      browser.afterClear = () => change(browser);
      await assert.rejects(run(), /apply_failed/);
      assert.equal(readStored().pendingWebRtc, true);
      assert.equal(browser.removals.length, 0);
      browser.allowed = true;
      browser.current = released;
      await restart().recover();
      assert.equal(readStored().pendingWebRtc, false);
      assert.equal(browser.removals.length, 0);
    });
  }
});

test('release and revoke verifies privacy independently and retries without another clear', async t => {
  for (const [label, result] of [
    ['remove resolved true but permission remained', () => true],
    ['browser denied removal', () => false],
    ['browser rejected removal', () => { throw new Error('denied'); }],
  ]) {
    await t.test(label, async () => {
      const { browser, run, readStored } = revokeHarness();
      browser.onRemove = result;
      await assert.rejects(run(), /privacy_revoke_failed/);
      assert.equal(browser.allowed, true);
      assert.equal(readStored().pendingWebRtc, false);
      assert.deepEqual(readStored().webRtc, { enabled: false, owned: false });
      browser.onRemove = null;
      assert.deepEqual(await run(readStored().revision), { ok: true });
      assert.equal(browser.clears, 1);
      assert.equal(browser.allowed, false);
    });
  }
});

test('release and revoke never drops a new grant that replaced the original during clear', async () => {
  const { browser, controller, run } = revokeHarness();
  const events = [];
  browser.afterClear = () => {
    for (const removed of [true, false]) {
      events.push(controller.permissionsChanged({ permissions: ['privacy'] }, removed));
    }
  };
  await assert.rejects(run(), /privacy_revoke_failed/);
  await Promise.all(events);
  assert.equal(browser.removals.length, 0);
  assert.equal(browser.allowed, true);
});

test('a fulfilled WebRTC clear that leaves control behind stays pending across restart', async () => {
  let observed = restricted;
  const clears = [];
  const h = webRtcHarness({
    get: async () => observed,
    clear: async args => { clears.push(args); },
  });
  await assert.rejects(h.controller.handle(restoreWebRtc, h.sender), /apply_failed/);
  assert.deepEqual(h.readStored().webRtc, { enabled: false, owned: true });
  assert.equal(h.readStored().pending, true);
  await assert.rejects(h.restart().recover());
  assert.equal(h.readStored().pendingWebRtc, true);
  assert.deepEqual(clears, [{ scope: 'regular' }, { scope: 'regular' }]);

  // The value can stay the same when another extension takes control.
  observed = { ...restricted, levelOfControl: 'controlled_by_other_extensions' };
  await h.restart().recover();
  assert.deepEqual(clears, Array(3).fill({ scope: 'regular' }));
  assert.deepEqual(observed, { ...restricted, levelOfControl: 'controlled_by_other_extensions' });
  assert.deepEqual(h.readStored().webRtc, { enabled: false, owned: false });
  assert.equal(h.readStored().pendingWebRtc, false);
  assert.equal(h.readStored().pending, false);
});

test('a missing or inconclusive WebRTC readback cannot finish a removal', async t => {
  for (const [label, result] of [
    ['read rejected', new Error('privacy unavailable')],
    ['owner missing', { value: 'default' }],
    ['value missing', { levelOfControl: 'controllable_by_this_extension' }],
    ['unknown owner', { value: 'default', levelOfControl: 'unknown' }],
    ['still controlled', { ...restricted, value: 'default_public_interface_only' }],
  ]) {
    await t.test(label, async () => {
      let cleared = false;
      const h = webRtcHarness({
        get: async () => {
          if (!cleared) return restricted;
          if (result instanceof Error) throw result;
          return result;
        },
        clear: async () => { cleared = true; },
      });
      await assert.rejects(h.controller.handle(restoreWebRtc, h.sender), /apply_failed/);
      assert.equal(cleared, true);
      assert.equal(h.readStored().pendingWebRtc, true);
      assert.equal(h.readStored().webRtc.owned, true);
    });
  }
});

test('revocation during clear invalidates even a cached successful WebRTC readback', async () => {
  let allowed = true;
  let clears = 0;
  const h = webRtcHarness({
    get: async () => clears ? released : restricted,
    clear: async () => { clears++; allowed = false; },
  }, async () => allowed);
  await assert.rejects(h.controller.handle(restoreWebRtc, h.sender), /apply_failed/);
  assert.equal(h.readStored().pendingWebRtc, true);
  allowed = true;
  await h.controller.permissionsChanged({ permissions: ['privacy'] }, false);
  assert.equal(clears, 1);
  assert.equal(h.readStored().pendingWebRtc, false);
});

test('revoked privacy invalidates a stale owned read and cannot re-enable WebRTC after restart', async () => {
  let allowed = true;
  let sets = 0;
  const h = webRtcHarness({
    get: async () => restricted,
    set: async () => { sets++; allowed = false; },
  }, async () => allowed, { webRtc: { enabled: false, owned: false } });
  await assert.rejects(h.controller.handle({ ...restoreWebRtc, enabled: true }, h.sender), /apply_failed/);
  await h.controller.permissionsChanged({ permissions: ['privacy'] }, true);
  assert.equal((await h.controller.handle(getState, h.sender)).state.webRtc.owned, false);
  allowed = true;
  await h.controller.permissionsChanged({ permissions: ['privacy'] }, false);
  await h.restart().recover();
  assert.equal(sets, 1);
});

test('revoking privacy cancels a failed enable before another grant or startup can replay it', async () => {
  let allowed = true;
  let sets = 0;
  const h = webRtcHarness({
    get: async () => sets ? restricted : released,
    set: async () => { sets++; throw new Error('interrupted'); },
  }, async () => allowed, { webRtc: { enabled: false, owned: false } });
  await assert.rejects(h.controller.handle({ ...restoreWebRtc, enabled: true }, h.sender), /apply_failed/);
  allowed = false;
  await h.controller.permissionsChanged({ permissions: ['privacy'] }, true);
  allowed = true;
  await h.controller.permissionsChanged({ permissions: ['privacy'] }, false);
  await h.restart().recover();
  assert.equal(sets, 1);
  assert.equal(h.readStored().pendingWebRtc, false);
});

test('a pending WebRTC removal recovers even when a language retry lacks host access', async () => {
  let clears = 0;
  const h = webRtcHarness({
    get: async () => clears ? released : restricted,
    clear: async () => { clears++; },
  }, async ({ origins }) => !origins, {
    webRtc: { enabled: false, owned: true }, pendingWebRtc: true, pending: true,
    global: { languageMode: 'manual', language: 'ja' }, pendingLanguage: true,
  });
  await assert.rejects(h.restart().recover(), /permission_required/);
  assert.equal(clears, 1);
  assert.equal(h.readStored().pendingWebRtc, false);
  assert.equal(h.readStored().pendingLanguage, true);
});

test('a WebRTC restart without a permission event reconciles an interrupted enable without writing', async () => {
  for (const observed of [released, restricted]) {
    let sets = 0;
    const h = webRtcHarness({
      get: async () => observed,
      set: async () => { sets++; },
    }, async () => true, {
      webRtc: { enabled: true, owned: false }, pending: true, pendingWebRtc: true,
    });
    await h.restart().recover();
    assert.equal(sets, 0);
    assert.equal(h.readStored().webRtc.owned, observed === restricted);
    assert.equal(h.readStored().pendingWebRtc, false);
  }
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
      get: async () => writes.length ? released : restricted,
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

const route = { host: 'route.example.com', languageMode: 'route', language: '', includeSubdomains: false };
const parent = { host: 'example.com', languageMode: 'manual', language: 'ja', includeSubdomains: true };
const manual = { host: 'local.example.com', languageMode: 'manual', language: 'ko', includeSubdomains: false };

function routePermissionHarness() {
  let language = 'fr-CA';
  let nativeAllowed = true;
  let dynamicFailure = false;
  let sessionFailure = false;
  let revokeOnNextRouteCheck = false;
  const scripts = new Map();
  const revokedOrigins = new Set();
  const dynamicRules = new Map();
  const sessionRules = new Map();
  const update = (rules, { removeRuleIds, addRules }) => {
    for (const id of removeRuleIds) rules.delete(id);
    for (const rule of addRules) rules.set(rule.id, rule);
  };
  const connection = {
    status: () => language ? 'host-responded-unverified' : 'unavailable',
    serviceCheck: () => language ? { status: 'negotiated', checkedAt: Date.now() } : null,
    secondaryPolicy: () => language ? {
      language: { state: 'configured', value: language },
      timezone: { state: 'configured', value: 'Asia/Tokyo' },
      siteRules: { revision: 'rules-1', defaultRoute: 'secondary', omitted: 0, primary: [], secondary: [] },
    } : null,
    disconnect: () => { language = null; },
  };
  const h = harness(undefined, {
    runtime: {
      id: 'test-extension', getManifest: () => ({ permissions: ['scripting'] }),
      getURL: path => path.startsWith('regional/') ? `data:text/plain,${path}` : `moz-extension://test-extension/${path}`,
    },
    permissions: { contains: async ({ permissions, origins }) => {
      const allowed = (!permissions?.includes('nativeMessaging') || nativeAllowed)
        && !origins?.some(origin => revokedOrigins.has(origin));
      const routeOrigin = `*://${route.host}/*`;
      if (revokeOnNextRouteCheck && origins?.includes(routeOrigin)) revokedOrigins.add(routeOrigin);
      return allowed;
    } },
    scripting: {
      getRegisteredContentScripts: async () => [...scripts.values()],
      registerContentScripts: async values => { for (const script of values) scripts.set(script.id, script); },
      updateContentScripts: async values => { for (const script of values) scripts.set(script.id, script); },
      unregisterContentScripts: async ({ ids }) => { for (const id of ids) scripts.delete(id); },
    },
    declarativeNetRequest: {
      getDynamicRules: async () => [...dynamicRules.values()],
      updateDynamicRules: async change => {
        if (dynamicFailure) throw new Error('dynamic update failed');
        update(dynamicRules, change);
      },
      getSessionRules: async () => {
        if (sessionFailure) throw new Error('session read failed');
        return [...sessionRules.values()];
      },
      updateSessionRules: async change => update(sessionRules, change),
    },
  }, connection);
  async function save(profile) {
    return h.controller.handle({
      type: 'saveProfile', profile, confirmed: true, baseRevision: h.readStored()?.revision ?? 0,
    }, h.sender);
  }
  function languageAt(host) {
    const rules = [...sessionRules.values(), ...dynamicRules.values()];
    return rules.filter(rule => new RegExp(rule.condition.regexFilter).test(`https://${host}/`))
      .sort((left, right) => right.priority - left.priority)[0]?.action.requestHeaders?.[0]?.value;
  }
  return {
    ...h, save, languageAt,
    setLanguage: value => { language = value; },
    failDynamicUpdates: () => { dynamicFailure = true; },
    failSessionRead: () => { sessionFailure = true; },
    revokeAfterRouteCheck: () => { revokeOnNextRouteCheck = true; },
    hasRegionalTimezone: () => [...scripts.keys()].some(id => id.startsWith('nrr-regional-timezone-')),
    revokeNativePermission: () => { nativeAllowed = false; },
    grantNativePermission: () => { nativeAllowed = true; },
    revokeHostPermission: host => { revokedOrigins.add(`*://${host}/*`); },
    grantHostPermission: host => { revokedOrigins.delete(`*://${host}/*`); },
  };
}

test('loss and recovery of NRR language preserves local rules and restores the route with its new value', async () => {
  const h = routePermissionHarness();
  await h.save(parent);
  await h.save(route);
  await h.save(manual);
  assert.equal(h.languageAt(route.host), 'fr-CA');
  assert.equal(h.languageAt(manual.host), 'ko');

  h.setLanguage(null);
  await h.controller.resetSiteDecisions();
  assert.equal(h.languageAt(route.host), 'ja', 'the route site should inherit the parent site while NRR is unavailable');
  assert.equal(h.languageAt(manual.host), 'ko');

  h.setLanguage('de-DE');
  await h.controller.syncRegionalProfile();
  assert.equal(h.languageAt(route.host), 'de-DE', 'the returning connection must supply the fresh language');
  assert.equal(h.languageAt(manual.host), 'ko');
});

test('native permission revocation clears a route language even while policy is still cached', async () => {
  const h = routePermissionHarness();
  await h.save(route);
  assert.equal(h.languageAt(route.host), 'fr-CA');

  h.revokeNativePermission();
  await h.controller.resetSiteDecisions();
  assert.equal(h.languageAt(route.host), undefined);
});

test('an offline saved route does not block saving a local exception', async () => {
  const h = routePermissionHarness();
  await h.save(route);
  h.setLanguage(null);
  await h.controller.resetSiteDecisions();

  await h.save(manual);
  assert.equal(h.languageAt(manual.host), 'ko');
  await assert.rejects(h.save({ ...route, host: 'other.example.com' }), /route_unavailable/);
});

test('revoking one route origin preserves the other route and the local exception', async () => {
  const h = routePermissionHarness();
  const otherRoute = { ...route, host: 'other.example.com' };
  await h.save(parent);
  await h.save(route);
  await h.save(otherRoute);
  await h.save(manual);
  h.revokeHostPermission(route.host);
  await h.controller.resetSiteDecisions();

  assert.equal(h.languageAt(route.host), 'ja');
  assert.equal(h.languageAt(otherRoute.host), 'fr-CA');
  assert.equal(h.languageAt(manual.host), 'ko');
  await assert.rejects(h.save(route), /permission_required/);
});

test('granting one route origin again restores its language without editing the saved profile', async () => {
  const h = routePermissionHarness();
  await h.save(route);
  await h.save(manual);
  h.revokeHostPermission(route.host);
  await h.controller.resetSiteDecisions();
  assert.equal(h.languageAt(route.host), undefined);
  const before = h.readStored();
  h.grantHostPermission(route.host);
  await h.controller.permissionsChanged({ origins: [`*://${route.host}/*`] }, false);
  assert.equal(h.languageAt(route.host), 'fr-CA');
  assert.equal(h.languageAt(manual.host), 'ko');
  assert.deepEqual(h.readStored(), before);
});

test('revoking Native Messaging closes the live port and discards a cached policy without waiting for an alarm', async () => {
  const h = routePermissionHarness();
  await h.save(route);
  await h.save(manual);
  const { intent } = await h.controller.handle({ type: 'beginConnectNrr', confirmed: true }, h.sender);
  h.revokeNativePermission();
  await h.controller.permissionsChanged({ permissions: ['nativeMessaging'] }, true);
  const status = await h.controller.handle({ type: 'getIntegration' }, h.sender);
  assert.equal(status.nrrSecondaryPolicy, null);
  assert.equal(status.nrrServiceStatus, 'unknown');
  assert.equal(h.languageAt(route.host), undefined);
  assert.equal(h.languageAt(manual.host), 'ko');
  h.grantNativePermission();
  await assert.rejects(h.controller.handle({ type: 'connectNrr', confirmed: true, intent }, h.sender), /conflict/);
});

test('returning privacy retries only a requested WebRTC cleanup when host permissions are missing', async () => {
  const state = { ...emptyState(), webRtc: { owned: true, enabled: false },
    global: { languageMode: 'manual', language: 'ja' }, pending: true, pendingLanguage: true, pendingWebRtc: true };
  let clears = 0;
  const h = harness(state, {
    permissions: { contains: async ({ origins }) => !origins },
    privacy: { network: { webRTCIPHandlingPolicy: {
      get: async () => clears ? released : restricted,
      clear: async () => { clears++; },
      set: async () => assert.fail('granting privacy must not enable a setting'),
    } } },
  });
  await h.controller.permissionsChanged({ permissions: ['privacy'] }, false);
  assert.equal(clears, 1);
  assert.equal(h.readStored().pendingWebRtc, false);
  assert.equal(h.readStored().pendingLanguage, true);
});

test('disconnect clears route language even without the regional profile enabled', async () => {
  const h = routePermissionHarness();
  await h.save(route);
  const reply = await h.controller.handle({ type: 'disconnectNrr', confirmed: true }, h.sender);
  assert.equal(reply.ok, true);
  assert.equal(h.languageAt(route.host), undefined);
});

test('a new controller clears retained route rules during startup without pending state', async () => {
  const h = routePermissionHarness();
  await h.save(parent);
  await h.save(route);
  assert.equal(h.languageAt(route.host), 'fr-CA');

  h.setLanguage(null);
  await h.restart().recover();
  assert.equal(h.languageAt(route.host), 'ja');
});

test('saving a new route without its origin leaves storage and rules unchanged', async () => {
  const h = routePermissionHarness();
  h.revokeHostPermission(route.host);
  await assert.rejects(h.save(route), /permission_required/);
  const reply = await h.controller.handle(getState, h.sender);
  assert.equal(reply.state.revision, 0);
  assert.deepEqual(reply.state.profiles, []);
  assert.equal(h.languageAt(route.host), undefined);
});

test('disconnect clears regional session rules even if clearing dynamic rules fails', async () => {
  const h = routePermissionHarness();
  await h.save(route);
  await h.controller.handle({ type: 'setRegionalProfile', enabled: true, confirmed: true, baseRevision: 1 }, h.sender);
  assert.equal(h.languageAt('unmatched.example.net'), 'fr-CA');

  h.failDynamicUpdates();
  await assert.rejects(h.controller.handle({ type: 'disconnectNrr', confirmed: true }, h.sender), /dynamic update failed/);
  assert.equal(h.languageAt('unmatched.example.net'), undefined);
});

test('disconnect clears the regional timezone when session DNR cannot be read', async () => {
  const h = routePermissionHarness();
  await h.save(route);
  await h.controller.handle({ type: 'setRegionalProfile', enabled: true, confirmed: true, baseRevision: 1 }, h.sender);
  assert.equal(h.hasRegionalTimezone(), true);

  h.failSessionRead();
  await assert.rejects(h.controller.handle({ type: 'disconnectNrr', confirmed: true }, h.sender), /session read failed/);
  assert.equal(h.hasRegionalTimezone(), false);
});

test('a route origin revoked after planning makes the explicit save fail', async () => {
  const h = routePermissionHarness();
  h.revokeAfterRouteCheck();
  await assert.rejects(h.save(route), /permission_required/);
  assert.equal(h.languageAt(route.host), undefined);
});
