import assert from 'node:assert/strict';
import test from 'node:test';
import { attachLanguageControls } from './options-dom.mjs';

test('allowing Native Messaging replaces only the denial from the previous connection attempt', async t => {
  const nodes = new Map();
  const listeners = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {
      id, disabled: false, hidden: false, value: '', checked: false, textContent: '', dataset: {},
      setAttribute() {}, replaceChildren() {}, append() {}, focus() {}, scrollIntoView() {},
      querySelectorAll: () => [], addEventListener(type, callback) { listeners.set(`${id}:${type}`, callback); },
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
    getElementById: node, querySelector: () => node('main'), querySelectorAll: () => [], createElement: () => ({}),
    addEventListener() {},
  };
  globalThis.localStorage = { getItem: () => null, setItem() {} };
  t.mock.method(globalThis, 'setInterval', () => 1);
  t.after(() => {
    delete globalThis.browser;
    delete globalThis.document;
    delete globalThis.localStorage;
  });

  let allowed = false;
  let connectError;
  let integration = 'disconnected';
  let nextIntent = 0;
  const permissionListeners = [];
  globalThis.browser = {
    i18n: { getMessage: key => key, getUILanguage: () => 'en' },
    permissions: {
      onAdded: { addListener: callback => permissionListeners.push(callback) },
      request: async scope => {
        assert.deepEqual(scope, { permissions: ['nativeMessaging'] });
        if (allowed) for (const callback of permissionListeners) callback(scope);
        return allowed;
      },
    },
    runtime: { getManifest: () => ({ version: '0.1.2' }), sendMessage: async message => {
      if (message.type === 'getState') return { ok: true, integration, capabilities: { webRtc: true },
        state: { revision: 0, pending: false, global: { languageMode: 'system', language: 'en' },
          profiles: [], webRtc: { enabled: false, owned: false } } };
      if (message.type === 'getIntegration') return { ok: true, integration };
      if (message.type === 'beginConnectNrr') return { ok: true, intent: ++nextIntent };
      assert.equal(message.type, 'connectNrr');
      assert.equal(message.intent, nextIntent);
      assert.equal(allowed, true);
      if (connectError) return { ok: false, error: connectError };
      integration = 'unavailable';
      return { ok: true };
    } },
  };

  await import('../src/ui/options.js');
  await new Promise(resolve => setImmediate(resolve));
  const connect = () => listeners.get('connect-nrr:click')({ currentTarget: node('connect-nrr') });
  const visibleNotice = () => node('notice').hidden ? '' : node('notice').textContent;
  await connect();
  assert.equal(visibleNotice(), 'error_permission_denied');

  allowed = true;
  await connect();
  assert.equal(node('connection').textContent, 'connection_unavailable');
  assert.equal(visibleNotice(), '', 'the previous Native Messaging refusal is no longer true');

  const { reportError } = await import('../src/ui/common.js');
  reportError('permission_denied');
  await connect();
  assert.equal(visibleNotice(), 'error_permission_denied', 'preserve an unrelated refusal with the same wording');

  connectError = 'apply_failed';
  await connect();
  assert.equal(visibleNotice(), 'error_apply_failed', 'preserve a new connection error after permission succeeds');
});
