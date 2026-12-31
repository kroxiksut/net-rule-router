import assert from 'node:assert/strict';
import test from 'node:test';
import { buildLanguageRules } from '../src/controller.js';
import { attachLanguageControls } from './options-dom.mjs';

const host = 'shop.example.org';
const ownZone = { host, languageMode: 'inherit', timezone: 'Europe/Paris' };
const nodes = new Map();
const node = id => {
  if (!nodes.has(id)) nodes.set(id, {
    id, dataset: {}, hidden: true, textContent: '', value: '', events: {}, focus() {}, setAttribute() {},
    querySelectorAll: () => [], replaceChildren(...items) { this.items = items; },
    addEventListener(type, fn) { this.events[type] = fn; },
  });
  return nodes.get(id);
};
let reply;
let allows;
let refresh;
let dynamic;
let session;
let grantChanged;
let grantRemoved;

test.before(async () => {
  const form = node('site-form');
  form.elements = {
    host: node('host'), includeSubdomains: node('include-subdomains'),
    language: node('language'), languageMode: node('language-mode'),
  };
  attachLanguageControls(form, node);
  globalThis.document = {
    documentElement: { dataset: {} }, body: { dataset: { title: 'popup_title' } },
    getElementById: node, querySelectorAll: () => [], createElement: () => ({}),
  };
  globalThis.localStorage = { getItem: () => null };
  globalThis.browser = {
    i18n: { getUILanguage: () => 'en', getMessage: (key, value) => [key, value].filter(Boolean).join(' ') },
    tabs: { query: async () => [{ id: 17, url: 'https://' + host }] },
    permissions: { contains: async scope => allows(scope),
      onAdded: { addListener: fn => { grantChanged = fn; } },
      onRemoved: { addListener: fn => { grantRemoved = fn; } } },
    declarativeNetRequest: {
      getDynamicRules: async () => dynamic(),
      getSessionRules: async () => session,
    },
    runtime: { getManifest: () => ({ permissions: ['scripting'] }), sendMessage: async () => reply },
  };
  const original = globalThis.setInterval;
  globalThis.setInterval = fn => { refresh = fn; };
  try {
    reset();
    await import('../src/ui/popup.js');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('site-panel').hidden, false);
  } finally {
    globalThis.setInterval = original;
  }
});

function reset() {
  node('notice').hidden = true;
  delete node('notice').dataset.key;
  reply = {
    ok: true, state: { global: { languageMode: 'system' }, profiles: [] },
    localTimezones: { available: true, registeredHosts: [] }, capabilities: { webRtc: true },
  };
  allows = () => true;
  dynamic = () => buildLanguageRules(reply.state, mode => mode || 1);
  session = [];
}

async function update() {
  refresh();
  await new Promise(resolve => setImmediate(resolve));
}

test.beforeEach(reset);

test('popup reuses its rules notice while an eligible site is awaiting an individual check', async () => {
  Object.assign(reply.state, { regionalEnabled: true, regionalHostConsent: true });
  Object.assign(reply, {
    integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated', nrrPolicyReadStatus: 'partial',
    nrrSecondaryPolicy: { language: { state: 'configured', value: 'ja' },
      siteRules: { revision: 'rules-7', omitted: 1, primary: [], secondary: [{ kind: 'exact', host }] } },
  });
  await update();
  assert.equal(node('popup-missing-rules').hidden, false);
  assert.equal(node('popup-rules-hint').textContent, 'regional_site_check_update');

  allows = () => false;
  await update();
  assert.equal(node('popup-missing-rules').hidden, true);
  assert.equal(node('popup-regional-access').hidden, false);

  allows = () => true;
  reply.siteDecision = 'primary';
  await update();
  assert.equal(node('popup-missing-rules').hidden, true);
});

test('a pause awaiting removal never claims that inheritance is already restored', async () => {
  reply.state = { ...reply.state, revision: 6, pausedProfiles: [ownZone], pendingTimezones: [host] };
  await update();
  assert.match(node('quick-summary').textContent, /bulk_paused_pending/);
  reply.state.pendingTimezones = [];
  await update();
  assert.doesNotMatch(node('quick-summary').textContent, /bulk_paused_pending/);
});

test('a quick switch waits for confirmation and only requests this exact host on apply', async t => {
  const select = node('quick-profile');
  const apply = node('quick-apply');
  const messages = [];
  const prompts = [];
  const send = browser.runtime.sendMessage;
  t.after(() => {
    browser.runtime.sendMessage = send;
    delete browser.permissions.request;
    allows = () => true;
    grantChanged({ origins: ['*://*/*'] });
    delete browser.tabs.reload;
  });
  reply.state.revision = 8;
  reply.state.namedProfiles = [{ id: 'to', name: 'Toronto', languageMode: 'manual', language: 'fr-CA', timezone: 'America/Toronto' }];
  reply.state.pausedProfiles = [{ host, languageMode: 'system' }];
  allows = () => false;
  grantRemoved({ origins: ['*://*/*'] });
  browser.runtime.sendMessage = async message => {
    if (message.type !== 'getState') messages.push(message);
    return reply;
  };
  browser.permissions.request = async scope => { prompts.push(scope); return false; };
  await update();
  assert.equal(node('quick-panel').hidden, false);
  select.value = 'to';
  select.events.change();
  assert.match(node('quick-summary').textContent, /America\/Toronto/);
  assert.match(node('quick-summary').textContent, /bulk_paused_replace/);
  assert.equal(prompts.length, 0);
  await apply.events.click();
  assert.deepEqual(prompts, [{ origins: ['*://' + host + '/*'] }]);
  assert.equal(messages.length, 0);
  browser.permissions.request = async () => true;
  await apply.events.click();
  assert.deepEqual(messages, [{ type: 'assignNamedProfile', hosts: [host], id: 'to', confirmed: true, baseRevision: 8 }]);
  assert.equal(node('reload-tab').hidden, false);
  browser.tabs.reload = async () => {};
  await node('reload-tab').events.click();
});

test('quick restore removes the whole site exception and reports both settings instead of language alone', async t => {
  const send = browser.runtime.sendMessage;
  t.after(() => {
    browser.runtime.sendMessage = send;
    delete browser.tabs.reload;
  });
  reply.state = { ...reply.state, revision: 10, profiles: [{ ...ownZone, namedProfileId: 'paris' }],
    namedProfiles: [{ id: 'paris', name: 'France', languageMode: 'inherit', timezone: 'Europe/Paris' }] };
  await update();
  const writes = [];
  browser.runtime.sendMessage = async message => {
    if (message.type !== 'getState') {
      writes.push(message);
      reply.state = { ...reply.state, revision: 11, profiles: [] };
    }
    return reply;
  };
  node('quick-profile').value = ':inherit';
  node('quick-profile').events.change();
  await node('quick-apply').events.click();
  assert.deepEqual(writes, [{ type: 'bulkSiteProfiles', action: 'delete', hosts: [host], baseRevision: 10, confirmed: true }]);
  browser.tabs.reload = async () => {};
  await node('reload-tab').events.click();
  assert.equal(node('notice').dataset.key, 'editor_restored');
});

test('an open quick switch cannot apply a changed template from another window', async t => {
  const select = node('quick-profile');
  reply.state = { ...reply.state, revision: 1, namedProfiles: [{ id: 'sys', name: 'Default', languageMode: 'system' }] };
  await update();
  select.value = 'sys';
  select.events.change();
  const send = browser.runtime.sendMessage;
  t.after(() => { browser.runtime.sendMessage = send; });
  const writes = [];
  browser.runtime.sendMessage = async message => {
    if (message.type !== 'getState') writes.push(message);
    return reply;
  };
  reply.state = { ...reply.state, revision: 2,
    namedProfiles: [{ ...reply.state.namedProfiles[0], name: 'Updated elsewhere' }] };
  await update();
  assert.equal(node('quick-apply').disabled, true);
  await node('quick-apply').events.click();
  assert.deepEqual(writes, []);
});

test('expiry at a different site keeps the quick draft and applies it with the current revision', async t => {
  const startedAt = 1_800_000_000_000;
  const expiresAt = startedAt + 900_000;
  let now = expiresAt - 1000;
  t.mock.method(Date, 'now', () => now);
  const select = node('quick-profile');
  const send = browser.runtime.sendMessage;
  const writes = [];
  t.after(() => { browser.runtime.sendMessage = send; });
  browser.runtime.sendMessage = async message => {
    if (message.type !== 'getState') writes.push(message);
    return reply;
  };
  reply.state = { ...reply.state, revision: 3,
    namedProfiles: [{ id: 'sys', name: 'Default', languageMode: 'system' }],
    temporarySiteExceptions: [{ host: 'different.example.org', languageMode: 'system', startedAt, expiresAt }] };
  await update();
  select.value = 'sys';
  select.events.change();
  now = expiresAt;
  const { temporarySiteExceptions, ...expired } = reply.state;
  reply.state = { ...expired, revision: 4 };
  await update();
  assert.equal(select.value, 'sys');
  assert.notEqual(node('notice').dataset.key, 'error_conflict');
  assert.equal(node('quick-apply').disabled, false);
  assert.deepEqual(writes, []);
  await node('quick-apply').events.click();
  assert.deepEqual(writes, [{ type: 'assignNamedProfile', hosts: [host], id: 'sys', baseRevision: 4, confirmed: true }]);
});

test('expiry cannot rebase a quick draft after an early removal, a change to this site, or a concurrent edit', async t => {
  const startedAt = 1_800_000_000_000;
  const expiresAt = startedAt + 900_000;
  let now = expiresAt - 1000;
  t.mock.method(Date, 'now', () => now);
  const select = node('quick-profile');
  for (const [site, removedAt, change] of [
    ['different.example.org', expiresAt - 1, {}],
    [host, expiresAt, {}],
    ['different.example.org', expiresAt, { namedProfiles: [{ id: 'sys', name: 'Updated', languageMode: 'system' }] }],
    ['different.example.org', expiresAt, { pendingTimezones: [host] }],
  ]) {
    now = expiresAt - 1000;
    reply.state = { ...reply.state, revision: 5,
      namedProfiles: [{ id: 'sys', name: 'Default', languageMode: 'system' }],
      temporarySiteExceptions: [{ host: site, languageMode: 'system', startedAt, expiresAt }] };
    await update();
    select.value = 'sys';
    select.events.change();
    now = removedAt;
    const { temporarySiteExceptions, ...previous } = reply.state;
    reply.state = { ...previous, revision: 6, ...change };
    await update();
    assert.equal(select.value, '');
    assert.equal(node('notice').dataset.key, 'error_conflict');
    assert.equal(node('quick-apply').disabled, true);
  }
});

test('the popup explains which named profile supplies this host and warns before detaching', async () => {
  reply.state.namedProfiles = [{ id: 'ca', name: 'Canada', languageMode: 'manual', language: 'fr-CA', timezone: 'Europe/Paris' }];
  reply.state.profiles = [{ ...ownZone, languageMode: 'manual', language: 'fr-CA', namedProfileId: 'ca' }];
  await update();
  for (const key of ['timezone-source', 'language-source']) assert.match(node(key).textContent, /Canada/);
  assert.match(node('scope').textContent, /named_detach_hint/);
  reply.state.profiles = [];
  await update();
  assert.doesNotMatch(node('language-source').textContent, /Canada/);
});

test('a popup with access to all sites saves an exception without a second origin prompt', async t => {
  const prompts = [];
  const writes = [];
  const send = browser.runtime.sendMessage;
  t.after(() => {
    browser.runtime.sendMessage = send;
    delete browser.permissions.request;
  });
  browser.permissions.request = async scope => { prompts.push(scope); return false; };
  browser.runtime.sendMessage = async message => {
    if (message.type === 'saveProfile') writes.push(message.profile.host);
    return reply;
  };
  await update();
  const form = node('site-form');
  form.elements.languageMode.value = 'manual';
  form.elements.language.value = 'fr';
  form.events.submit({ preventDefault() {} });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(prompts, []);
  assert.deepEqual(writes, [host]);
  // The actual popup closes on reload. Complete that action before the shared
  // DOM is reused by other tests.
  browser.tabs.reload = async () => {};
  t.after(() => { delete browser.tabs.reload; });
  await node('reload-tab').events.click();
});

test('revoking access for a time-zone-only exception tells the user to grant access, not wait', async () => {
  reply.state.profiles = [ownZone];
  allows = () => false;
  await update();
  assert.match(node('timezone-source').textContent, /popup_summary_permission/);
  assert.doesNotMatch(node('timezone-source').textContent, /popup_summary_registered/);
  allows = () => true;
  await update();
  assert.match(node('timezone-source').textContent, /popup_summary_pending/);
});

test('parent language and a local zone show their separate origins and limited coverage', async () => {
  reply.state.profiles = [ownZone, {
    host: 'example.org', includeSubdomains: true, languageMode: 'manual', language: 'ja',
  }];
  reply.localTimezones.registeredHosts = [host];
  await update();
  assert.match(node('language-source').textContent, /popup_summary_inherited example\.org/);
  assert.match(node('language-source').textContent, /popup_summary_headers/);
  assert.match(node('timezone-source').textContent, /site_local_override/);
  assert.match(node('timezone-source').textContent, /popup_summary_registered/);
  assert.match(node('timezone-source').textContent, /popup_summary_partial/);
});

test('a remaining single-site grant cannot confirm the NRR profile after broad access is revoked', async t => {
  Object.assign(reply, {
    integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
    regionalStatus: 'language_timezone', siteDecision: 'secondary',
    nrrSecondaryPolicy: {
      siteRules: { omitted: 1, primary: [], secondary: [] },
      language: { state: 'configured', value: 'fr-CA' },
      timezone: { state: 'configured', value: 'America/Toronto' },
    },
  });
  reply.state.regionalEnabled = true;
  allows = scope => !scope.origins?.includes('*://*/*');
  await update();
  for (const field of ['language-source', 'timezone-source']) {
    assert.match(node(field).textContent, /popup_summary_regional/);
    assert.match(node(field).textContent, /popup_summary_permission/);
    assert.doesNotMatch(node(field).textContent, /popup_summary_registered|popup_summary_headers/);
  }
  const scope = [];
  browser.permissions.request = async value => {
    scope.push(value);
    allows = () => true;
    return true;
  };
  t.after(() => { delete browser.permissions.request; });
  assert.equal(node('popup-grant-regional').hidden, false);
  await node('popup-grant-regional').events.click();
  assert.deepEqual(scope, [{ origins: ['*://*/*'] }]);
  assert.equal(node('popup-regional-access').hidden, true);
});

test('a saved language must not look ready when only a different host has the same header rule', async () => {
  const profile = { host, includeSubdomains: false, languageMode: 'manual', language: 'ja' };
  reply.state.profiles = [profile];
  const rules = dynamic();
  dynamic = () => buildLanguageRules({ ...reply.state, profiles: [{ ...profile, host: 'elsewhere.test' }] }, mode => mode || 1);
  await update();
  assert.match(node('language-source').textContent, /popup_summary_unconfirmed/);
  assert.equal(node('reload-hint').hidden, true);
  dynamic = () => rules;
  await update();
  assert.match(node('language-source').textContent, /popup_summary_headers/);
  assert.equal(node('reload-hint').hidden, false);
  dynamic = () => { throw new Error('DNR unavailable'); };
  await update();
  assert.match(node('language-source').textContent, /popup_summary_unconfirmed/);
  assert.equal(node('reload-hint').hidden, true);
});

test('a local browser exception must take precedence over a registered regional language', async () => {
  Object.assign(reply, {
    integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
    regionalStatus: 'language_only', nrrSecondaryPolicy: {
      siteRules: { defaultRoute: 'secondary', primary: [], secondary: [] },
      language: { state: 'configured', value: 'fr-CA' },
    },
  });
  reply.state.regionalEnabled = true;
  session = [{
    id: 20000, priority: 2, condition: { regexFilter: '^https?://', resourceTypes: ['main_frame'] },
    action: { type: 'modifyHeaders', requestHeaders: [{ header: 'accept-language', operation: 'set', value: 'fr-CA' }] },
  }];
  await update();
  assert.match(node('language-source').textContent, /popup_summary_headers/);
  assert.equal(node('reload-hint').hidden, false);
  reply.state.profiles = [{ host, languageMode: 'system', includeSubdomains: false }];
  await update();
  assert.equal(node('summary-language').textContent, 'mode_system');
  assert.equal(node('language-source').textContent, 'site_local_override');
  assert.equal(node('reload-hint').hidden, true);
});

test('popup names missing browser access and links to the matching control', async t => {
  const opened = [];
  browser.tabs.create = async ({ url }) => opened.push(url);
  browser.runtime.getURL = path => path;
  t.after(() => { delete browser.tabs.create; delete browser.runtime.getURL; });
  reply.state.profiles = [ownZone];
  allows = () => false;
  await update();
  assert.equal(node('popup-site-access').hidden, false);
  await node('popup-review-site').events.click();
  assert.deepEqual(opened, ['ui/options.html#site-profiles?host=' + host]);
  allows = () => true;
  reply.localTimezones.available = false;
  await update();
  assert.equal(node('popup-site-access').hidden, true);
  assert.equal(node('timezone-source').dataset.status, 'unavailable');
  assert.equal(node('reload-tab').hidden, true);
});

test('a live response without site lists offers connection details and keeps the editor enabled', async () => {
  Object.assign(reply, {
    integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
    nrrSecondaryPolicy: { language: { state: 'unknown' }, timezone: { state: 'unknown' } },
  });
  await update();
  assert.equal(node('popup-missing-rules').hidden, false);
  assert.equal(node('site-panel').hidden, false);
  reply.nrrSecondaryPolicy.siteRules = { defaultRoute: 'primary', omitted: 0, primary: [], secondary: [] };
  await update();
  assert.equal(node('popup-missing-rules').hidden, true);
});

test('page diagnosis distinguishes an Intl zone match from different Date times', async t => {
  reply.state.profiles = [ownZone];
  reply.localTimezones.registeredHosts = [host];
  browser.scripting = { executeScript: async () => [{ frameId: 0, result: {
    language: 'en', timezone: 'Europe/Paris', dateTimes: ['12:15', '12:15'],
  } }] };
  t.after(() => { delete browser.scripting; });
  await update();
  await node('diagnose-site').events.click();
  assert.equal(node('site-diagnostics-date').textContent, 'site_diag_date_differs');
  assert.equal(node('site-diagnostics-status').textContent, 'site_diag_zone_matches Europe/Paris');
});

test('reload acts on the tab described by the popup and refuses a different page', async t => {
  const reloaded = [];
  const query = browser.tabs.query;
  browser.tabs.reload = async id => reloaded.push(id);
  t.after(() => { browser.tabs.query = query; delete browser.tabs.reload; });
  reply.state.profiles = [ownZone];
  reply.localTimezones.registeredHosts = [host];
  await update();
  assert.equal(node('reload-tab').hidden, false);
  browser.tabs.query = async () => [{ id: 17, url: 'https://other.example' }];
  await node('reload-tab').events.click();
  assert.deepEqual(reloaded, []);
  browser.tabs.query = query;
  await node('reload-tab').events.click();
  assert.deepEqual(reloaded, [17]);
});

test('a different NRR zone retires the previous match without automatically reading the tab again', async t => {
  const zone = { state: 'configured', value: 'America/Toronto' };
  reply.state.regionalEnabled = true;
  Object.assign(reply, {
    integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated', regionalStatus: 'timezone_only',
    nrrSecondaryPolicy: { timezone: zone, siteRules: { defaultRoute: 'secondary', primary: [], secondary: [] } },
  });
  let visits = 0;
  browser.scripting = { executeScript: async () => {
    visits++;
    return [{ frameId: 0, result: { timezone: 'America/Toronto' } }];
  } };
  t.after(() => { delete browser.scripting; });
  await update();
  await node('diagnose-site').events.click();
  assert.equal(node('site-diagnostics-status').textContent, 'site_diag_zone_matches America/Toronto');
  await update();
  assert.equal(node('site-diagnostics-values').hidden, false);
  zone.value = 'Asia/Tokyo';
  await update();
  assert.equal(node('summary-timezone').textContent, 'Asia/Tokyo');
  assert.equal(node('site-diagnostics-values').hidden, true);
  assert.equal(node('site-diagnostics-status').textContent, 'site_diag_profile_changed');
  assert.equal(visits, 1);
  await node('diagnose-site').events.click();
  assert.equal(node('site-diagnostics-status').textContent, 'site_diag_zone_differs Asia/Tokyo');
  assert.equal(visits, 2);
});

test('a late page reading cannot confirm the old header after a site permission is revoked', async t => {
  reply.state.profiles = [{ host, languageMode: 'manual', language: 'ja', includeSubdomains: false }];
  const pending = Promise.withResolvers();
  browser.scripting = { executeScript: () => pending.promise };
  t.after(() => { delete browser.scripting; });
  await update();
  assert.equal(node('language-source').dataset.status, 'headers');
  const reading = node('diagnose-site').events.click();
  await new Promise(resolve => setImmediate(resolve));
  allows = () => false;
  await update();
  pending.resolve([{ frameId: 0, result: { language: 'ja', timezone: 'Asia/Tokyo' } }]);
  await reading;
  assert.equal(node('language-source').dataset.status, 'permission');
  assert.equal(node('site-diagnostics-values').hidden, true);
  assert.equal(node('site-diagnostics-status').textContent, 'site_diag_profile_changed');
  assert.equal(node('diagnose-site').disabled, false);
});

for (const source of ['site', 'regional']) {
  test(`changing only ${source} Date coverage retires a previous match for the same time zone`, async t => {
    const local = { ...ownZone, extendedTimezone: true };
    if (source === 'site') {
      reply.state.profiles = [local];
      reply.localTimezones.registeredHosts = [host];
    } else {
      reply.state.regionalEnabled = true;
      reply.state.regionalExtendedTimezone = true;
      Object.assign(reply, {
        integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated', regionalStatus: 'timezone_only',
        nrrSecondaryPolicy: {
          timezone: { state: 'configured', value: ownZone.timezone },
          siteRules: { defaultRoute: 'secondary', primary: [], secondary: [] },
        },
      });
    }
    browser.scripting = { executeScript: async () => [{ frameId: 0, result: {
      timezone: ownZone.timezone, dateTimes: ['13:15', '14:15'],
    } }] };
    t.after(() => { delete browser.scripting; });
    await update();
    await node('diagnose-site').events.click();
    assert.equal(node('site-diagnostics-date').textContent, 'site_diag_date_matches');
    assert.equal(node('site-diagnostics-values').hidden, false);
    if (source === 'site') delete local.extendedTimezone;
    else delete reply.state.regionalExtendedTimezone;
    await update();
    assert.equal(node('summary-timezone').textContent, ownZone.timezone);
    assert.equal(node('site-diagnostics-values').hidden, true);
    assert.equal(node('site-diagnostics-status').textContent, 'site_diag_profile_changed');
  });
}
