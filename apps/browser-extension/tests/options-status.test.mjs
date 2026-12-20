import assert from 'node:assert/strict';
import test from 'node:test';
import { attachLanguageControls } from './options-dom.mjs';

test('a lost host clears reported capabilities without overwriting an unsaved edit', async () => {
  const nodes = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {
      id, disabled: false, hidden: false, value: '', checked: false, dataset: {},
      setAttribute() {}, replaceChildren() {}, append() {}, focus() {}, scrollIntoView() {},
      querySelectorAll: () => [], addEventListener() {},
    });
    return nodes.get(id);
  }
  node('global-form').elements = { languageMode: node('global-mode'), language: node('global-language') };
  node('profile-form').elements = { host: node('site-host'), languageMode: node('site-mode'),
    language: node('site-language'), includeSubdomains: node('include-subdomains') };
  for (const id of ['global-form', 'profile-form']) attachLanguageControls(node(id), node);
  node('webrtc-form').elements = { acknowledge: node('acknowledge') };
  globalThis.document = {
    documentElement: { dataset: {} }, body: { dataset: { title: 'options_title' } }, hidden: false,
    getElementById: node, querySelector: () => node('main'), querySelectorAll: () => [], createElement: () => ({}), addEventListener() {},
  };
  globalThis.localStorage = { getItem: () => null, setItem() {} };
  let timer;
  let interval;
  let scriptsAllowed = false;
  const originalSetInterval = globalThis.setInterval;
  globalThis.setInterval = (callback, delay) => { timer = callback; interval = delay; return 1; };
  globalThis.browser = {
    i18n: { getMessage: (key, value) => value ? `${key}: ${value}` : key, getUILanguage: () => 'en' },
    permissions: { request: async () => true },
    userScripts: { getScripts: async () => {
      if (!scriptsAllowed) throw new Error('permission unavailable');
      return [];
    } },
    runtime: { id: 'test-extension', getManifest: () => ({ permissions: ['userScripts'] }), sendMessage: async message => {
      if (message.type === 'getState') return { ok: true, integration: 'host-responded-unverified',
        nrrServiceStatus: 'negotiated', nrrServiceCheckedAt: 1700000000000,
        nrrCapabilityStates: { language: 'supported', timezone: 'unsupported', webrtc: 'applied' },
        state: { revision: 0, pending: false, global: { languageMode: 'system', language: 'en' },
          profiles: [], webRtc: { enabled: false, owned: false } }, capabilities: { webRtc: true } };
      if (message.type === 'getIntegration') return { ok: true, integration: 'unavailable' };
      throw new Error(`unexpected request: ${message.type}`);
    } },
  };
  try {
    await import('../src/ui/options.js');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('site-timezone-permission').textContent, 'site_timezone_permission_off');
    assert.equal(node('site-timezone-permission-help').hidden, false);
    assert.equal(node('connection').textContent, 'connection_host_responded_unverified');
    assert.equal(node('nrr-service-status').textContent, 'nrr_service_negotiated');
    assert.ok(node('nrr-service-checked-at').textContent.includes('2023'));
    assert.equal(node('nrr-capability-language').textContent, 'nrr_capability_supported');
    assert.equal(node('nrr-capability-timezone').textContent, 'nrr_capability_unsupported');
    assert.equal(node('nrr-capability-webrtc').textContent, 'nrr_capability_applied');
    const { renderConnection } = await import('../src/ui/common.js');
    renderConnection({ integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
      nrrCapabilityStates: { language: 'unknown', timezone: 'unknown', webrtc: 'unknown' },
      state: { pending: false } });
    assert.equal(node('nrr-capabilities').hidden, true, 'unknown host diagnostics should not look like missing policy values');
    renderConnection({ integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
      nrrCapabilityStates: { language: 'unknown', timezone: 'unsupported', webrtc: 'unknown' },
      state: { pending: false } });
    assert.equal(node('nrr-capabilities').hidden, false);
    assert.equal(node('nrr-capability-row-language').hidden, true);
    assert.equal(node('nrr-capability-row-timezone').hidden, false);
    assert.equal(node('nrr-capability-row-webrtc').hidden, true);
    renderConnection({ integration: 'host-responded-unverified', nrrServiceStatus: 'unavailable',
      nrrServiceCheckedAt: 1700000000000, state: { pending: false } });
    assert.equal(node('nrr-service-status').textContent, 'nrr_service_unavailable');
    assert.ok(node('nrr-service-checked-at').textContent.includes('2023'));
    node('global-language').value = 'unsaved input';
    scriptsAllowed = true;
    assert.equal(typeof timer, 'function', 'the open page must refresh the host status');
    assert.equal(interval, 3000);
    await timer();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('site-timezone-permission').textContent, 'site_timezone_permission_on');
    assert.equal(node('site-timezone-permission-help').hidden, true);
    assert.equal(node('connection').textContent, 'connection_unavailable');
    assert.equal(node('nrr-service-status').textContent, 'nrr_service_unknown');
    assert.equal(node('nrr-service-checked-at').textContent, '');
    assert.equal(node('nrr-capabilities').hidden, true);
    assert.equal(node('global-language').value, 'unsaved input');
  } finally {
    globalThis.setInterval = originalSetInterval;
    delete globalThis.browser;
    delete globalThis.document;
    delete globalThis.localStorage;
  }
});
