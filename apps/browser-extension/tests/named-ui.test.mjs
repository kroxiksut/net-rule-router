import assert from 'node:assert/strict';
import test from 'node:test';
import { attachLanguageControls } from './options-dom.mjs';
import { siteRows, filterSites } from '../src/ui/site-list.js';

const canada = { id: 'canada', name: 'Montréal', languageMode: 'manual', language: 'fr-CA', timezone: 'America/Toronto' };
const linked = { host: 'shop.example.org', namedProfileId: canada.id, includeSubdomains: false,
  languageMode: 'manual', language: canada.language, timezone: canada.timezone };
const rules = { primary: [{ host: 'work.example.org', kind: 'exact' }], secondary: [
  { host: 'shop.example.org', kind: 'exact' }, { host: 'example.net', kind: 'suffix' },
], defaultRoute: 'primary', omitted: 0 };

test('a linked exception remains discoverable by profile name in the assigned channel', () => {
  const rows = siteRows([linked], rules, [canada]);
  assert.deepEqual(filterSites(rows, 'secondary', 'montréal').map(row => row.host), [linked.host]);
  assert.deepEqual(filterSites(rows, 'primary', 'montréal'), []);
});

test('assigning several exact hosts previews replacements and never writes when access is denied', async t => {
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
  for (const id of ['profile-form', 'global-form', 'named-form']) {
    const form = node(id);
    form.elements = { languageMode: node(id + '-mode'), language: node(id + '-language') };
    attachLanguageControls(form, node);
  }
  Object.assign(node('profile-form').elements, { host: node('site-host'), includeSubdomains: node('subdomains') });
  node('profile-form').hidden = node('named-form').hidden = node('assign-form').hidden = true;
  node('webrtc-form').elements = { acknowledge: node('acknowledge') };
  const messages = [];
  const grants = [];
  let allowed = false;
  const state = { revision: 3, pending: false, regionalEnabled: true, global: { languageMode: 'system', language: 'en' },
    webRtc: { enabled: false, owned: false }, profiles: [{ host: 'edit.example.org', languageMode: 'system',
      includeSubdomains: true }], namedProfiles: [canada] };
  t.mock.method(globalThis, 'setInterval', () => 1);
  globalThis.document = {
    documentElement: { dataset: {} }, body: { dataset: { title: 'options_title' } },
    getElementById: node, querySelector: node, querySelectorAll: () => [], createElement: element, addEventListener() {},
  };
  globalThis.location = { hash: '#site-profiles' };
  globalThis.localStorage = { getItem: () => null };
  const permissions = new Set();
  const remembered = {};
  globalThis.browser = {
    i18n: { getMessage: (key, value) => value ? key + ' ' + value : key, getUILanguage: () => 'en' },
    storage: { local: { get: async () => remembered, set: async value => Object.assign(remembered, value) } },
    permissions: { contains: async scope => permissions.has(scope.origins[0]), request: async scope => { grants.push(scope); return allowed; } },
    scripting: { getRegisteredContentScripts: async () => [], registerContentScripts() {},
      updateContentScripts() {}, unregisterContentScripts() {} },
    runtime: { getManifest: () => ({ permissions: ['scripting'] }), sendMessage: async message => {
      if (!['getState', 'getIntegration'].includes(message.type)) messages.push(message);
      return { ok: true, state, capabilities: { webRtc: false }, localTimezones: { available: true, registeredHosts: [] },
        integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
        nrrSecondaryPolicy: { channel: 'secondary', siteRules: { ...rules, primary: [], secondary: [
          { kind: 'exact', host: 'edit.example.org' },
        ] }, language: { state: 'configured', value: 'el' }, timezone: { state: 'configured', value: 'Asia/Nicosia' } } };
    } },
  };
  t.after(() => {
    for (const key of ['browser', 'document', 'location', 'localStorage']) delete globalThis[key];
  });
  await import('../src/ui/options.js');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(typeof node('assign-sites').events.click, 'function', node('notice').textContent);
  node('assign-sites').events.click();
  node('assign-choice').value = canada.id;
  node('assign-hosts').value = 'edit.example.org, work.example.org\nWORK.example.org';
  node('assign-hosts').events.input();
  assert.match(JSON.stringify(node('assign-preview').children), /edit\.example\.org/);
  assert.deepEqual(grants, []);
  const submit = () => node('assign-form').events.submit({ preventDefault() {} });
  await submit();
  assert.deepEqual(grants, [{ origins: ['*://edit.example.org/*', '*://work.example.org/*'] }]);
  assert.deepEqual(messages, []);
  assert.equal(node('assign-form').hidden, false);
  allowed = true;
  await submit();
  assert.deepEqual(messages, [{ type: 'assignNamedProfile', id: canada.id,
    hosts: ['edit.example.org', 'work.example.org'], baseRevision: 3, confirmed: true }]);
  await t.test('replacing a subtree requires a visible warning for this specific host', () => {
    node('assign-sites').events.click();
    node('assign-hosts').value = 'edit.example.org';
    node('assign-hosts').events.input();
    assert.match(JSON.stringify(node('assign-preview').children), /named_narrow/);
    node('assign-cancel').events.click();
  });
  await t.test('the site editor reuses an existing exact grant and warns about losing the subdomains', async () => {
    permissions.add('*://edit.example.org/*');
    grants.length = messages.length = 0;
    node('profile-list').children[0].children[2].events.click();
    node('site-named').value = canada.id;
    node('site-named').events.change();
    assert.equal(node('site-timezone-value').value, canada.timezone);
    assert.equal(node('subdomains').checked, false);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('named-narrow').hidden, false);
    assert.equal(node('nrr-region-comparison').dataset.tone, 'warning');
    await node('nrr-remember-mismatch').events.click();
    assert.equal(node('nrr-region-comparison').dataset.tone, 'info');
    assert.equal(node('site-named').value, canada.id);
    await node('profile-form').events.submit({ preventDefault() {} });
    assert.deepEqual(grants, []);
    assert.equal(messages[0]?.type, 'assignNamedProfile');
    assert.equal(node('named-narrow').textContent, 'named_narrow');
  });
  await t.test('assign from another page does not hide a draft site or open a batch under it', () => {
    if (!node('profile-form').hidden) node('cancel-profile').events.click();
    node('add-profile').events.click();
    node('site-host').value = 'draft.example.org';
    node('named-list').children[0].children[1].events.click();
    assert.equal(node('assign-form').hidden, true);
    assert.equal(node('profile-form').hidden, false);
    assert.equal(node('site-host').value, 'draft.example.org');
    assert.equal(node('notice').textContent, 'named_finish_edit');
  });
});
