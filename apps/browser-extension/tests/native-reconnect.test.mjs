import assert from 'node:assert/strict';
import test from 'node:test';
import { createController } from '../src/controller.js';
import { createNativeConnection } from '../src/native-connection.js';

const policy = {
  version: 1, channel: 'secondary',
  language: { state: 'configured', source: 'secondary', value: 'fr-CA' },
  timezone: { state: 'configured', source: 'secondary', value: 'America/Toronto' },
  site_rules: {
    revision: 'new', omitted: 0, default_route: 'primary',
    primary: [{ kind: 'exact', host: 'first.example' }],
    secondary: [{ kind: 'exact', host: 'second.example' }],
  },
};

function harness(t) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const ports = [];
  const api = {
    storage: { local: { get: async () => ({}) } },
    runtime: { connectNative() {
      const port = {
        sent: [],
        onMessage: { addListener: fn => { port.receive = fn; } },
        onDisconnect: { addListener: fn => { port.disconnect = fn; } },
        postMessage: message => port.sent.push(message),
        answer: (fields, request = port.sent.at(-1)) => port.receive({
          ...request, product: 'NetRuleRouter', ...fields,
        }),
      };
      ports.push(port);
      return port;
    } },
  };
  const connection = createNativeConnection(api);
  const start = () => {
    const result = connection.connect();
    const port = ports.at(-1);
    port.answer({ service: 'unknown', policyReadVersion: 1 });
    return { result, port };
  };
  return { api, connection, ports, start };
}

test('a late NRR socket restores both lists on the same connection without sending a site', async t => {
  const { connection, ports, start } = harness(t);
  const { result, port } = start();
  const first = port.sent.at(-1);
  port.answer({ service: 'unavailable' });
  t.mock.timers.tick(1000);
  const retry = port.sent.at(-1);
  assert.equal(retry.type, 'service-negotiate');
  assert.notEqual(retry.requestId, first.requestId);
  port.answer({ service: 'negotiated' }, first);
  assert.equal(port.sent.at(-1), retry);
  port.answer({ service: 'negotiated' });
  assert.equal(port.sent.at(-1).type, 'secondary-policy-get');
  port.answer({ policy });
  assert.equal(await result, 'host-responded-unverified');
  assert.equal(ports.length, 1);
  assert.ok(port.sent.every(message => !Object.hasOwn(message, 'hostname')));
  const { siteRules } = connection.secondaryPolicy();
  assert.deepEqual(siteRules.primary, policy.site_rules.primary);
  assert.deepEqual(siteRules.secondary, policy.site_rules.secondary);
});

test('a restart between negotiation and policy read needs fresh negotiation before accepting a new snapshot', async t => {
  const { connection, start } = harness(t);
  const { result, port } = start();
  port.answer({ service: 'negotiated' });
  const firstRead = port.sent.at(-1);
  port.answer({ policy: null });
  t.mock.timers.tick(1000);
  assert.equal(port.sent.at(-1).type, 'service-negotiate');
  port.answer({ service: 'negotiated' });
  const nextRead = port.sent.at(-1);
  assert.equal(nextRead.type, 'secondary-policy-get');
  assert.notEqual(nextRead.requestId, firstRead.requestId);
  port.answer({ policy }, firstRead);
  assert.equal(connection.secondaryPolicy(), null);
  port.answer({ policy });
  await result;
  assert.equal(connection.secondaryPolicy().siteRules.revision, 'new');
});

test('revoking native access cancels a pending retry and discards late answers', async t => {
  const { api, connection, start } = harness(t);
  const controller = createController(api, () => 1, {}, connection);
  const { result, port } = start();
  port.answer({ service: 'unavailable' });
  await controller.permissionsChanged({ permissions: ['nativeMessaging'] }, true);
  t.mock.timers.tick(6000);
  port.answer({ service: 'negotiated' });
  assert.equal(await result, 'disconnected');
  assert.equal(connection.status(), 'disconnected');
  assert.equal(connection.secondaryPolicy(), null);
  assert.deepEqual(port.sent.map(message => message.type), ['hello', 'service-negotiate']);
});

test('repeated outages share a single retry budget and never revive the previous lists', async t => {
  const { connection, start } = harness(t);
  const previous = start();
  previous.port.answer({ service: 'negotiated' });
  previous.port.answer({ policy });
  await previous.result;
  const { result, port } = start();
  port.answer({ service: 'unavailable' });
  assert.equal(connection.secondaryPolicy(), null);
  t.mock.timers.tick(1000);
  port.answer({ service: 'negotiated' });
  port.answer({ policy: null });
  t.mock.timers.tick(6000);
  await result;
  assert.deepEqual(port.sent.map(message => message.type),
    ['hello', 'service-negotiate', 'service-negotiate', 'secondary-policy-get']);
  assert.equal(connection.secondaryPolicy(), null);
});

test('a port closing after service negotiation cannot report a successful policy connection', async t => {
  const { connection, start } = harness(t);
  const { result, port } = start();
  port.postMessage = () => { throw new Error('Attempting to use a disconnected port object'); };
  port.answer({ service: 'negotiated' });
  assert.equal(await result, 'unavailable');
  assert.equal(connection.serviceCheck().status, 'unknown');
  assert.equal(connection.secondaryPolicy(), null);
  assert.equal(connection.policyReadStatus(), 'unknown');

  const next = start();
  next.port.answer({ service: 'negotiated' });
  next.port.answer({ policy });
  await next.result;
  assert.equal(connection.secondaryPolicy().siteRules.revision, 'new');
  assert.equal(connection.policyReadStatus(), 'ready');
});

test('a legacy host stays available without receiving an unsupported policy request', async t => {
  const { connection, ports } = harness(t);
  const result = connection.connect();
  const port = ports[0];
  port.answer({ service: 'unknown' });
  port.answer({ service: 'negotiated' });
  await result;

  const answer = connection.sitePolicy('first.example');
  t.mock.timers.tick(5000);
  assert.equal(await answer, null);
  assert.deepEqual(port.sent.map(message => message.type), ['hello', 'service-negotiate']);
  assert.equal(connection.status(), 'host-responded-unverified');
  assert.equal(connection.policyReadStatus(), 'unsupported');
});

test('losing a ready port during a lookup clears cached policy and settles other lookups', async t => {
  const { connection, start } = harness(t);
  const { result, port } = start();
  port.answer({ service: 'negotiated' });
  port.answer({ policy });
  await result;

  const first = connection.sitePolicy('first.example');
  const oldRequest = port.sent.at(-1);
  port.postMessage = () => { throw new Error('Attempting to use a disconnected port object'); };
  assert.equal(await connection.sitePolicy('second.example'), null);
  assert.equal(connection.status(), 'unavailable');
  assert.equal(connection.secondaryPolicy(), null);
  assert.equal(connection.serviceCheck().status, 'unknown');
  port.answer({ policy }, oldRequest);
  assert.equal(await first, null);
});
