import assert from 'node:assert/strict';
import test from 'node:test';
import { attachLanguageControls } from './options-dom.mjs';
import * as sites from '../src/ui/site-list.js';
import { decideSiteRegion } from '../src/site-region.js';

const host = 'shop.example.org';
const rules = {
  revision: 'v1', omitted: 0, defaultRoute: 'primary',
  primary: [{ kind: 'exact', host: 'login.example.org' }],
  secondary: [{ kind: 'suffix', host: 'example.org' }],
};
const reply = {
  integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
  nrrSecondaryPolicy: { channel: 'secondary', siteRules: rules,
    language: { state: 'configured', value: 'fr-CA' },
    timezone: { state: 'configured', value: 'America/Toronto' } },
};

test('a partial list cannot assign a channel, even when a displayed domain matches', () => {
  assert.equal(sites.assignedChannel(host, reply), 'secondary');
  assert.equal(sites.assignedChannel('login.example.org', reply), 'primary');
  assert.equal(sites.assignedChannel('notexample.org', reply), 'primary');
  const mixed = { ...reply, nrrSecondaryPolicy: { siteRules: { ...rules, omitted: 1 } } };
  assert.equal(sites.assignedChannel(host, mixed), 'unknown');
  assert.equal(sites.assignedChannel(host, { ...mixed, siteDecision: 'primary' }), 'primary');
  assert.equal(sites.assignedChannel(host, { ...reply, integration: 'unavailable' }), 'unknown');
});

test('a remembered mismatch expires when a new exit has the same country and time zone', () => {
  const input = {
    host, mode: 'manual', choice: { timezone: 'Asia/Nicosia' },
    profile: { ...reply.nrrSecondaryPolicy, regionalSnapshot: { state: 'current', generation: 'a'.repeat(64) } },
  };
  const remembered = decideSiteRegion(input).acknowledgement;
  assert.equal(decideSiteRegion({ ...input, remembered }).status, 'acknowledged');
  const profile = { ...input.profile, regionalSnapshot: { state: 'current', generation: 'b'.repeat(64) } };
  assert.equal(decideSiteRegion({ ...input, remembered, profile }).status, 'conflict');
});

test('an automatic zone warns only with a current observation, never from a stale one', () => {
  const profile = { channel: 'secondary', timezone: { state: 'follow-route' },
    regionalSnapshot: { state: 'current', timezone: 'America/Toronto' } };
  const input = { host, mode: 'manual', profile, choice: { timezone: 'Asia/Nicosia' } };
  assert.equal(decideSiteRegion(input).status, 'conflict');
  profile.regionalSnapshot.state = 'stale';
  assert.equal(decideSiteRegion(input).status, 'manual-unverified');
});

test('a time zone is searchable even if there is no language override', () => {
  const rows = sites.siteRows([{ host, languageMode: 'inherit', timezone: 'Asia/Tokyo' }], null);
  assert.equal(sites.filterSites(rows, 'local', 'TOKYO')[0]?.host, host);
});

test('a popup link opens the saved time zone and saving both fields never drops the time zone', async t => {
  const nodes = new Map();
  function element(id) {
    return {
      id, hidden: false, value: '', checked: false, textContent: '', dataset: {}, events: {}, children: [],
      setAttribute() {}, focus() {}, reset() {}, scrollIntoView() {}, querySelectorAll: () => [],
      addEventListener(type, fn) { this.events[type] = fn; },
      append(...values) { this.children.push(...values); },
      replaceChildren(...values) { this.children = values; },
    };
  }
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, element(id));
    return nodes.get(id);
  }
  const form = node('profile-form');
  form.hidden = true;
  form.elements = { host: node('site-host'), includeSubdomains: node('subdomains'),
    languageMode: node('site-mode'), language: node('site-language') };
  node('global-form').elements = { languageMode: node('global-mode'), language: node('global-language') };
  for (const item of [form, node('global-form')]) attachLanguageControls(item, node);
  node('webrtc-form').elements = { acknowledge: node('acknowledge') };
  const mutations = [];
  const remembered = {};
  const registrations = { available: true, registeredHosts: [host] };
  const pageEvents = {};
  const grants = [];
  const state = { revision: 3, pending: false, regionalEnabled: true,
    global: { languageMode: 'system', language: 'en' }, webRtc: { enabled: true, owned: true },
    profiles: [{ host, languageMode: 'inherit', includeSubdomains: false, timezone: 'Asia/Tokyo' }] };
  t.mock.method(globalThis, 'setInterval', () => 1);
  globalThis.document = {
    documentElement: { dataset: {} }, body: { dataset: { title: 'options_title' } },
    getElementById: node, querySelector: node, querySelectorAll: () => [], createElement: element, addEventListener(type, fn) { pageEvents[type] = fn; },
  };
  globalThis.location = { hash: '#site-profiles?host=' + host };
  globalThis.localStorage = { getItem: () => null };
  globalThis.browser = {
    i18n: { getMessage: (key, value) => value ? key + ' ' + value : key, getUILanguage: () => 'en' },
    storage: { local: { get: async () => remembered, set: async value => Object.assign(remembered, value) } },
    permissions: {
      request: async scope => { grants.push(scope); return true; },
      onRemoved: { addListener(fn) { pageEvents.removed = fn; } },
      onAdded: { addListener(fn) { pageEvents.added = fn; } },
    },
    userScripts: { getScripts: async () => [] },
    runtime: { getManifest: () => ({ permissions: ['userScripts'] }), sendMessage: async message => {
      if (message.type !== 'getState' && message.type !== 'getIntegration') mutations.push(message);
      if (message.type === 'setWebRtc' && !message.enabled && state.pendingWebRtc) {
        return { ok: false, error: 'apply_failed' };
      }
      return { ok: true, ...reply, state, capabilities: { webRtc: true },
        localTimezones: structuredClone(registrations) };
    } },
  };
  t.after(() => {
    for (const key of ['browser', 'document', 'location', 'localStorage', 'confirm']) delete globalThis[key];
  });
  await import('../src/ui/options.js');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(form.hidden, false, node('notice').textContent);
  assert.equal(form.elements.host.value, host);
  assert.equal(node('site-timezone-value').value, 'Asia/Tokyo');
  assert.equal(node('nrr-remember-mismatch').hidden, false);
  assert.deepEqual(mutations, []);
  assert.deepEqual(grants, []);
  form.elements.languageMode.value = 'manual';
  form.elements.language.value = 'ja';
  node('site-timezone-value').value = 'Europe/Paris';
  await form.events.submit({ preventDefault() {} });
  assert.deepEqual(grants, [{ origins: ['*://shop.example.org/*'] }]);
  assert.equal(mutations.length, 1);
  assert.equal(mutations[0].profile.timezone, 'Europe/Paris');
  assert.equal(mutations[0].profile.language, 'ja');
  assert.equal(mutations[0].baseRevision, 3);
  assert.equal(form.hidden, true);

  const row = () => node('profile-list').children.find(item => item.children[0].children[0].textContent === host);
  const description = () => row().children[0].children.map(item => item.textContent);
  const edit = () => row().children[1].events.click();
  const cancel = () => { if (!form.hidden) node('cancel-profile').events.click(); };
  await t.test('changing from inherited to browser language invalidates a remembered zone mismatch', async () => {
    edit();
    await new Promise(resolve => setImmediate(resolve));
    await node('nrr-remember-mismatch').events.click();
    assert.equal(node('nrr-remember-mismatch').hidden, true);
    form.elements.languageMode.value = 'system';
    form.events.change();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('nrr-remember-mismatch').hidden, false);
  });
  cancel();
  Object.assign(state.profiles[0], { languageMode: 'manual', language: 'ja', includeSubdomains: true });
  await t.test('clearing a zone never requests subdomain access for an unchanged language', async () => {
    grants.length = 0;
    mutations.length = 0;
    edit();
    node('restore-site-timezone').events.click();
    await form.events.submit({ preventDefault() {} });
    assert.equal(mutations[0]?.profile.timezone, null);
    assert.deepEqual(grants, []);
  });
  cancel();
  await t.test('a wildcard language never makes the zone look inherited by subdomains', () => {
    assert.ok(description().some(line => line.includes('list_manual') && line.includes('list_subdomains')));
    assert.ok(description().some(line => line.includes('Asia/Tokyo') && line.includes('list_exact')));
  });
  await t.test('cancelling removal of all settings leaves the record and the draft intact', async () => {
    mutations.length = 0;
    globalThis.confirm = () => false;
    edit();
    form.elements.languageMode.value = 'inherit';
    node('restore-site-timezone').events.click();
    await form.events.submit({ preventDefault() {} });
    assert.deepEqual(mutations, []);
    assert.equal(form.hidden, false);
  });
  cancel();
  await t.test('returning after revoking access refreshes registration status without discarding the draft', async () => {
    assert.ok(description().some(line => line.includes('popup_summary_registered')));
    edit();
    node('site-timezone-value').value = 'Europe/Paris';
    registrations.registeredHosts = [];
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('site-timezone-value').value, 'Europe/Paris');
    assert.ok(description().some(line => line.includes('popup_summary_pending')));
  });
  cancel();
  await t.test('losing privacy updates WebRTC ownership without replacing a draft or requesting access', async () => {
    grants.length = 0;
    mutations.length = 0;
    edit();
    node('site-timezone-value').value = 'Europe/Paris';
    node('global-language').value = 'fr';
    assert.equal(node('webrtc-state').textContent, 'webrtc_owned');
    state.webRtc = { enabled: true, owned: false };
    pageEvents.removed({ permissions: ['privacy'] });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('webrtc-state').textContent, 'webrtc_drift');
    assert.equal(node('site-timezone-value').value, 'Europe/Paris');
    assert.equal(node('global-language').value, 'fr');
    assert.deepEqual(grants, []);
    assert.deepEqual(mutations, []);
  });
  cancel();
  await t.test('a failed WebRTC restore remains reachable until cleanup is confirmed', async () => {
    grants.length = 0;
    mutations.length = 0;
    const restore = node('webrtc-restore');
    state.webRtc = { enabled: false, owned: false };
    state.pendingWebRtc = true;
    await restore.events.click();
    assert.equal(mutations[0]?.type, 'setWebRtc');
    assert.equal(mutations[0]?.enabled, false);
    assert.equal(restore.hidden, false);
    pageEvents.added({ permissions: ['privacy'] });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(restore.hidden, false);
    state.pendingWebRtc = false;
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(restore.hidden, true);
    assert.deepEqual(grants, []);
    assert.equal(mutations.length, 1);
  });
  await t.test('a failed zone removal stays visible and can be retried after the profile disappeared', async () => {
    globalThis.confirm = () => true;
    mutations.length = 0;
    grants.length = 0;
    state.profiles = [];
    state.pendingTimezones = [host];
    node('profile-filter').value = 'local';
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    assert.ok(row(), 'pending cleanup disappeared from the site list');
    assert.ok(description().some(line => line.includes('timezone_removal_pending')));
    await row().children[2].events.click();
    assert.equal(mutations[0]?.type, 'deleteSiteOverrides');
    assert.equal(mutations[0]?.host, host);
    assert.deepEqual(grants, []);
  });
});
