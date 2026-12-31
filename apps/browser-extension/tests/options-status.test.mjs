import assert from 'node:assert/strict';
import test from 'node:test';
import { attachLanguageControls } from './options-dom.mjs';

test('a lost host clears reported capabilities without overwriting an unsaved edit', async () => {
  const nodes = new Map();
  const listeners = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {
      id, disabled: false, hidden: false, value: '', checked: false, textContent: '', dataset: {},
      setAttribute() {}, replaceChildren() {}, append() {}, focus() {}, scrollIntoView() {},
      querySelectorAll: () => [], addEventListener(type, handler) { listeners.set(`${id}:${type}`, handler); },
    });
    return nodes.get(id);
  }
  node('global-form').elements = { languageMode: node('global-mode'), language: node('global-language') };
  node('profile-form').elements = { host: node('site-host'), languageMode: node('site-mode'),
    language: node('site-language'), includeSubdomains: node('include-subdomains') };
  for (const id of ['global-form', 'profile-form']) attachLanguageControls(node(id), node);
  node('webrtc-form').elements = { acknowledge: node('acknowledge') };
  node('profile-form').hidden = true;
  node('profile-form').reset = () => {};
  node('restart-extension').hidden = true;
  globalThis.document = {
    documentElement: { dataset: {} }, body: { dataset: { title: 'options_title' } }, hidden: false,
    getElementById: node, querySelector: () => node('main'), querySelectorAll: () => [], createElement: () => ({}), addEventListener() {},
  };
  globalThis.localStorage = { getItem: () => null, setItem() {} };
  let timer;
  let interval;
  let scriptsAllowed = false;
  const policy = {
    language: { state: 'unknown' }, timezone: { state: 'configured', value: 'America/Toronto' },
    siteRules: { revision: 'rules-1', primary: [], secondary: [], omitted: 1 },
  };
  let integration = { ok: true, integration: 'unavailable' };
  const requests = [];
  let reloads = 0;
  const confirmations = [];
  let restartConfirmed = false;
  const originalConfirm = globalThis.confirm;
  globalThis.confirm = message => {
    confirmations.push(message);
    return restartConfirmed;
  };
  let removePermission;
  const originalSetInterval = globalThis.setInterval;
  globalThis.setInterval = (callback, delay) => { timer = callback; interval = delay; return 1; };
  globalThis.browser = {
    i18n: { getMessage: (key, value) => value ? `${key}: ${value}` : key, getUILanguage: () => 'en' },
    permissions: {
      request: async () => true,
      onRemoved: { addListener: fn => { removePermission = fn; } },
    },
    scripting: {
      getRegisteredContentScripts: async () => {
        if (!scriptsAllowed) throw new Error('registrations unavailable');
        return [];
      },
      registerContentScripts() {}, updateContentScripts() {}, unregisterContentScripts() {},
    },
    runtime: { id: 'test-extension', getManifest: () => ({ version: '2.10.3', permissions: ['scripting'] }),
      reload: () => { reloads += 1; }, sendMessage: async message => {
      requests.push(message.type);
      if (message.type === 'getState') return { ok: true, integration: 'host-responded-unverified',
        nrrServiceStatus: 'negotiated', nrrServiceCheckedAt: 1700000000000,
        nrrSecondaryPolicy: policy,
        nrrCapabilityStates: { language: 'supported', timezone: 'unsupported', webrtc: 'applied' },
        state: { revision: 0, pending: false, global: { languageMode: 'system', language: 'en' },
          profiles: [], webRtc: { enabled: false, owned: false } }, capabilities: { webRtc: true },
        ...(integration.integration === 'disconnected' ? integration : {}),
        ...(integration.integration === 'disconnected' ? { nrrSecondaryPolicy: null } : {}) };
      if (message.type === 'getIntegration') return integration;
      if (message.type === 'disconnectNrr') {
        integration = { ok: true, integration: 'disconnected' };
        return integration;
      }
      throw new Error(`unexpected request: ${message.type}`);
    } },
  };
  try {
    await import('../src/ui/options.js');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('extension-version').textContent, '2.10.3', 'show the installed version even without NRR');
    assert.equal(node('site-timezone-permission').textContent, 'error_timezone_packaged_unavailable');
    assert.equal(node('connection').textContent, 'connection_host_responded_unverified');
    assert.equal(node('nrr-service-status').textContent, 'nrr_service_negotiated');
    assert.ok(node('nrr-service-checked-at').textContent.includes('2023'));
    assert.equal(node('nrr-capability-language').textContent, 'nrr_capability_supported');
    assert.equal(node('nrr-capability-timezone').textContent, 'nrr_capability_unsupported');
    assert.equal(node('nrr-capability-webrtc').textContent, 'nrr_capability_applied');
    assert.equal(node('site-assignments-status').textContent, 'sites_assignments_partial: 1', node('notice').textContent);
    const { renderConnection } = await import('../src/ui/common.js');
    for (const status of ['unsupported', 'unavailable', 'partial', 'ready']) {
      renderConnection({ integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
        nrrPolicyReadStatus: status, state: { pending: false } });
      assert.equal(node('nrr-policy-read-status').textContent, `nrr_policy_read_${status}`);
      assert.equal(node('nrr-policy-read-status').hidden, false);
    }
    renderConnection({ integration: 'unavailable', nrrConnectionFailure: 'ended', state: { pending: false } });
    assert.equal(node('nrr-policy-read-status').textContent, '');
    assert.equal(node('nrr-policy-read-status').hidden, true);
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
    renderConnection({ integration: 'unavailable', nrrConnectionFailure: 'ended', state: { pending: false } });
    assert.equal(node('connection').textContent, 'connection_ended');
    assert.equal(node('connection-detail').textContent, 'nrr_connection_failure_ended');
    assert.equal(node('nrr-connection-failure').hidden, true);
    const restart = node('restart-extension');
    const clickRestart = () => listeners.get('restart-extension:click')({ currentTarget: restart });
    assert.equal(restart.hidden, true);
    renderConnection({ integration: 'unavailable', nrrConnectionFailure: 'api-unavailable', state: { pending: false } });
    assert.equal(restart.hidden, false, 'offer restart only while the browser API is unavailable');
    clickRestart();
    assert.deepEqual(confirmations, ['connection_restart_confirm']);
    assert.equal(reloads, 0, 'cancelling preserves the current extension session');
    restartConfirmed = true;
    clickRestart();
    assert.equal(reloads, 1);
    assert.ok(!requests.includes('connectNrr'), 'restarting must not request a connection');
    renderConnection({ integration: 'unavailable', nrrConnectionFailure: 'not-found', state: { pending: false } });
    assert.equal(restart.hidden, true);
    clickRestart();
    assert.equal(reloads, 1, 'a stale button action must not restart the extension');
    node('global-language').value = 'unsaved input';
    scriptsAllowed = true;
    assert.equal(typeof timer, 'function', 'the open page must refresh the host status');
    assert.equal(interval, 3000);
    await timer();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('site-timezone-permission').textContent, 'site_timezone_packaged');
    assert.equal(node('connection').textContent, 'connection_unavailable');
    assert.equal(node('nrr-service-status').textContent, 'nrr_service_unknown');
    assert.equal(node('nrr-service-checked-at').textContent, '');
    assert.equal(node('nrr-capabilities').hidden, true);
    assert.equal(node('global-language').value, 'unsaved input');
    assert.match(node('site-assignments-status').textContent, /^sites_assignments_stale/);
    assert.equal(node('copy-nrr-timezone').hidden, false, 'the last time zone must survive termination of the host session');
    assert.equal(node('site-timezone-nrr').textContent, 'site_timezone_last_received: America/Toronto');
    listeners.get('add-profile:click')();
    node('site-host').value = 'other.example';
    node('site-timezone-value').value = 'Europe/Paris';
    listeners.get('cancel-profile:click')();
    listeners.get('add-profile:click')();
    assert.equal(node('profile-form').hidden, false);
    assert.equal(node('site-host').value, '');
    node('site-host').value = 'shop.example';
    assert.equal(node('site-timezone-value').value, '', 'the draft for another site is never carried over');
    listeners.get('copy-nrr-timezone:click')();
    assert.equal(node('site-timezone-value').value, 'America/Toronto');
    assert.equal(node('site-timezone-status').textContent, 'site_timezone_copied: America/Toronto');
    assert.equal(requests.includes('setSiteTimezone'), false, 'copy fills the draft without applying it');
    assert.equal(requests.includes('saveProfile'), false);
    integration = { ok: true, integration: 'host-responded-unverified', nrrSecondaryPolicy: {
      ...policy, timezone: { state: 'unknown' }, siteRules: undefined,
    } };
    await timer();
    assert.equal(node('copy-nrr-timezone').hidden, true, 'a newer policy with no time zone supersedes the last value');
    assert.match(node('site-assignments-status').textContent, /^sites_assignments_stale/);
    assert.equal(node('regional-profile-status').textContent, 'regional_profile_missing_rules',
      'a connected service without assignments must not tell the user to connect again');
    assert.equal(node('regional-profile-toggle').disabled, true, 'do not apply a profile to unknown sites');
    integration.nrrSecondaryPolicy = { ...policy, siteRules: undefined };
    await timer();
    assert.equal(node('regional-profile-status').textContent, 'regional_profile_missing_rules');
    assert.equal(node('copy-nrr-timezone').hidden, false, 'the manual editor still works with a partial response');
    integration = { ok: true, integration: 'host-responded-unverified', nrrSecondaryPolicy: policy };
    await timer();
    assert.notEqual(node('regional-profile-status').textContent, 'regional_profile_missing_rules');
    assert.equal(node('regional-profile-toggle').disabled, false);
    assert.equal(node('copy-nrr-timezone').hidden, false);
    removePermission({ permissions: ['nativeMessaging'] });
    assert.equal(node('copy-nrr-timezone').hidden, true, 'revocation discards the previously received time zone');
    assert.match(node('site-assignments-status').textContent, /^sites_assignments_unavailable/);
    assert.equal(node('site-timezone-value').value, 'America/Toronto', 'revocation preserves the draft');
    await timer();
    await listeners.get('disconnect-nrr:click')();
    assert.equal(node('copy-nrr-timezone').hidden, true, 'explicit disconnect clears the reusable value');
    assert.match(node('site-assignments-status').textContent, /^sites_assignments_unavailable/);
    assert.equal(node('site-timezone-value').value, 'America/Toronto', 'explicit disconnect preserves the user draft');
  } finally {
    globalThis.setInterval = originalSetInterval;
    if (originalConfirm === undefined) delete globalThis.confirm;
    else globalThis.confirm = originalConfirm;
    delete globalThis.browser;
    delete globalThis.document;
    delete globalThis.localStorage;
  }
});
