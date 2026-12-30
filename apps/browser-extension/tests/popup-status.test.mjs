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
    querySelectorAll: () => [], addEventListener(type, fn) { this.events[type] = fn; },
  });
  return nodes.get(id);
};
let reply;
let allows;
let refresh;
let dynamic;
let session;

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
    permissions: { contains: async scope => allows(scope) },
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
