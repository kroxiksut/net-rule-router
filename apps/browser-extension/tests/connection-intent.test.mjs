import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { createController } from '../src/controller.js';
import { createNativeConnection } from '../src/native-connection.js';

test('disconnect in another window invalidates a pending permission prompt', async () => {
  let starts = 0;
  let stops = 0;
  const api = {
    runtime: { id: 'test-extension', getURL: path => `moz-extension://test-extension/${path}` },
    permissions: { contains: async () => true },
    storage: { local: { get: async () => ({}) } },
  };
  const connection = {
    connect: async () => { starts += 1; },
    disconnect: () => { stops += 1; },
    status: () => 'disconnected',
  };
  const controller = createController(api, () => 1, { webRtc: true }, connection);
  const windowA = { id: 'test-extension', url: 'moz-extension://test-extension/ui/options.html', tab: { id: 1 } };
  const windowB = { id: 'test-extension', url: 'moz-extension://test-extension/ui/options.html', tab: { id: 2 } };

  const pending = await controller.handle({ type: 'beginConnectNrr', confirmed: true }, windowA);
  assert.equal(typeof pending.intent, 'string');
  assert.match(pending.intent, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu);
  await controller.handle({ type: 'disconnectNrr', confirmed: true }, windowB);
  try {
    await controller.handle({ type: 'connectNrr', confirmed: true, intent: pending.intent }, windowA);
  } catch (error) {
    assert.match(error.message, /cancel|conflict/u);
  }

  assert.equal(stops, 1);
  assert.equal(starts, 0, 'a stale permission result must not start the host');
});

test('granted Native Messaging without a browser API has its own diagnostic', async t => {
  let granted = false;
  let catalog;
  const api = {
    runtime: { id: 'test-extension', getURL: path => `chrome-extension://test-extension/${path}` },
    permissions: { contains: async scope => {
      assert.deepEqual(scope, { permissions: ['nativeMessaging'] });
      return granted;
    } },
    storage: { local: { get: async () => ({}) } },
    i18n: { getMessage: key => catalog[key]?.message, getUILanguage: () => 'en' },
  };
  const connection = createNativeConnection(api, 'win');
  const controller = createController(api, () => 1, { webRtc: true }, connection);
  const sender = { id: api.runtime.id, url: api.runtime.getURL('ui/options.html') };
  const check = async () => {
    const { intent } = await controller.handle({ type: 'beginConnectNrr', confirmed: true }, sender);
    return controller.handle({ type: 'connectNrr', confirmed: true, intent }, sender);
  };
  await assert.rejects(check(), /permission_required/u);
  assert.equal((await controller.handle({ type: 'getIntegration' }, sender)).integration, 'disconnected');

  granted = true;
  const unavailable = await check();
  assert.equal(unavailable.integration, 'unavailable');
  assert.equal(unavailable.nrrConnectionFailure, 'api-unavailable');
  assert.equal(unavailable.nrrServiceStatus, 'unknown');

  let attempts = 0;
  api.runtime.connectNative = () => {
    attempts += 1;
    throw new Error('test launch failure');
  };
  assert.equal((await controller.handle({ type: 'getIntegration' }, sender)).nrrConnectionFailure, 'api-unavailable');
  assert.equal(attempts, 0, 'a status read must never start the local component');
  const failedLaunch = await check();
  assert.equal(failedLaunch.nrrConnectionFailure, 'launch');
  assert.equal(attempts, 1);

  const nodes = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, { textContent: '', hidden: false });
    return nodes.get(id);
  }
  globalThis.browser = api;
  globalThis.document = { getElementById: node };
  t.after(() => {
    delete globalThis.browser;
    delete globalThis.document;
  });
  const { renderConnection } = await import('../src/ui/common.js');
  for (const locale of ['en', 'ru']) {
    catalog = JSON.parse(await readFile(new URL(`../src/_locales/${locale}/messages.json`, import.meta.url), 'utf8'));
    renderConnection({ ...unavailable, state: { pending: false } });
    assert.equal(node('connection').textContent, catalog.connection_api_unavailable.message);
    assert.equal(node('connection-detail').textContent, catalog.connection_api_unavailable_detail.message);
    assert.equal(node('nrr-connection-failure').hidden, true);

    renderConnection({ ...failedLaunch, state: { pending: false } });
    assert.equal(node('nrr-connection-failure').textContent, catalog.nrr_connection_failure_launch.message);
    assert.equal(node('nrr-connection-failure').hidden, false);
  }
});
