import assert from 'node:assert/strict';
import test from 'node:test';
import { attachLanguageControls } from './options-dom.mjs';

test('Yandex reports the received time zone separately from its unavailable application', async () => {
  const nodes = new Map();
  const listeners = new Map();
  const node = id => {
    if (!nodes.has(id)) nodes.set(id, {
      id, disabled: false, hidden: false, value: '', checked: false, textContent: '', dataset: {},
      setAttribute() {}, replaceChildren() {}, append() {}, focus() {}, scrollIntoView() {},
      querySelectorAll: () => [], addEventListener(type, fn) { listeners.set(`${id}:${type}`, fn); },
    });
    return nodes.get(id);
  };
  node('global-form').elements = { languageMode: node('global-mode'), language: node('global-language') };
  node('profile-form').elements = { host: node('site-host'), languageMode: node('site-mode'),
    language: node('site-language'), includeSubdomains: node('include-subdomains') };
  for (const id of ['global-form', 'profile-form']) attachLanguageControls(node(id), node);
  node('webrtc-form').elements = { acknowledge: node('acknowledge') };
  node('profile-form').hidden = true;
  node('profile-form').reset = () => {};
  globalThis.document = {
    documentElement: { dataset: {} }, body: { dataset: { title: 'options_title' } }, hidden: false,
    getElementById: node, querySelector: () => node('main'), querySelectorAll: () => [],
    createElement: () => ({}), addEventListener() {},
  };
  globalThis.localStorage = { getItem: () => null, setItem() {} };
  const navigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true, value: { userAgent: 'Mozilla/5.0 Chrome/134.0.0.0 YaBrowser/26.11.0.0 Safari/537.36' },
  });
  const originalSetInterval = globalThis.setInterval;
  globalThis.setInterval = () => 1;
  const opened = [];
  let rejectOpen = false;
  let fallbackSelected = false;
  node('timezone-permissions-url').select = () => { fallbackSelected = true; };
  globalThis.browser = {
    i18n: { getMessage: (key, value) => value ? `${key}: ${value}` : key, getUILanguage: () => 'en' },
    tabs: { create: async ({ url }) => {
      if (rejectOpen) throw new Error('browser denied internal navigation');
      opened.push(url);
    } },
    runtime: { id: 'pijehckagpjeemkbbmkcejkbkadecoid', getManifest: () => ({ permissions: ['userScripts'] }),
      sendMessage: async () => ({ ok: true, integration: 'host-responded-unverified',
        nrrSecondaryPolicy: { language: { state: 'unknown' }, timezone: { state: 'configured', value: 'America/Toronto' } },
        state: { revision: 0, pending: false, global: { languageMode: 'system', language: 'en' },
          profiles: [], webRtc: { enabled: false, owned: false } }, capabilities: { webRtc: true },
      }) },
  };
  try {
    await import('../src/ui/options.js');
    await new Promise(resolve => setImmediate(resolve));
    await listeners.get('open-timezone-permissions:click')();
    assert.deepEqual({
      received: node('nrr-policy-timezone').textContent,
      application: node('timezone-capability').textContent,
      help: node('site-timezone-permission-instructions').textContent,
      opened,
    }, {
      received: 'nrr_policy_timezone_received: America/Toronto',
      application: 'site_timezone_application_unavailable',
      help: 'site_timezone_permission_help_yandex',
      opened: ['browser://extensions/?id=pijehckagpjeemkbbmkcejkbkadecoid'],
    });

    listeners.get('add-profile:click')();
    node('site-host').value = 'example.com';
    node('site-timezone-value').value = 'America/Toronto';
    await listeners.get('profile-form:submit')({ preventDefault() {} });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('site-timezone-status').textContent, 'site_timezone_application_unavailable');

    rejectOpen = true;
    await listeners.get('open-timezone-permissions:click')();
    assert.equal(node('timezone-permissions-url').hidden, false);
    assert.equal(node('timezone-permissions-url').value, opened[0]);
    assert.equal(fallbackSelected, true);
  } finally {
    globalThis.setInterval = originalSetInterval;
    if (navigatorDescriptor) Object.defineProperty(globalThis, 'navigator', navigatorDescriptor);
    else delete globalThis.navigator;
    delete globalThis.browser;
    delete globalThis.document;
    delete globalThis.localStorage;
  }
});
