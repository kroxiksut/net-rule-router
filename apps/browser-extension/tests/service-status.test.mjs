import assert from 'node:assert/strict';
import test from 'node:test';
import { createNativeConnection } from '../src/native-connection.js';

function fakePort() {
  const sent = [];
  let receive;
  let disconnect;
  return {
    sent,
    onMessage: { addListener: fn => { receive = fn; } },
    onDisconnect: { addListener: fn => { disconnect = fn; } },
    postMessage: message => { sent.push(message); },
    disconnect: () => { disconnect(); },
    receive: message => { receive(message); },
  };
}

function answerHost(port, browserSettings) {
  const { sent } = port;
  port.receive({ ...sent[0], product: 'NetRuleRouter', service: 'unknown', capabilitiesVersion: 1 });
  const report = { state: 'unknown', reason: 'not-reported' };
  port.receive({ ...sent[1], type: 'capabilities', hostIdentity: 'unverified', service: 'unknown',
    capabilities: { language: report, timezone: report, webrtc: report }, browserSettings });
}

test('a host that accepts only hello and service-negotiate still negotiates without capabilities', async () => {
  const port = fakePort();
  const requests = [];
  port.postMessage = request => {
    requests.push(request);
    if (!['hello', 'service-negotiate'].includes(request.type)) {
      port.disconnect(); // The previous host rejects unknown operations and exits.
      return;
    }
    queueMicrotask(() => port.receive({
      ...request, product: 'NetRuleRouter',
      service: request.type === 'hello' ? 'unknown' : 'negotiated',
    }));
  };
  const connection = createNativeConnection({ runtime: { connectNative: () => port } });
  assert.equal(await connection.connect(), 'host-responded-unverified');
  assert.deepEqual(requests.map(request => request.type), ['hello', 'service-negotiate']);
  assert.notEqual(requests[0].requestId, requests[1].requestId);
  assert.equal(connection.serviceCheck().status, 'negotiated');
  assert.equal(connection.capabilityStates(), null);
  assert.equal(connection.browserSettings(), null);
});

test('settings report stays separate from negotiation and expires on disconnect', async () => {
  const report = { state: 'unknown', source: 'unknown', inheritance: 'unknown' };
  const browserSettings = { version: 1, language: report, timezone: report, webrtc: report };
  for (const [wire, expected] of [
    [browserSettings, browserSettings],
    [undefined, null],
    [{ ...browserSettings, version: 2 }, null],
    [{ ...browserSettings, language: { ...report, value: 'fr-CA' } }, null],
    [{ ...browserSettings, timezone: { ...report, source: 'service' } }, null],
  ]) {
    const port = fakePort();
    const connection = createNativeConnection({ runtime: { connectNative: () => port } });
    const ready = connection.connect();
    answerHost(port, wire);
    port.receive({ ...port.sent[2], product: 'NetRuleRouter', service: 'negotiated' });
    assert.equal(await ready, 'host-responded-unverified');
    assert.deepEqual(connection.browserSettings(), expected);
    port.disconnect();
    assert.equal(connection.browserSettings(), null);
  }
});

test('only a freshly correlated service reply records a negotiated result', async () => {
  const port = fakePort();
  const { sent } = port;
  const connection = createNativeConnection({ runtime: { connectNative: () => port } });
  const ready = connection.connect();
  answerHost(port);
  assert.equal(sent[2]?.type, 'service-negotiate');
  assert.equal(new Set(sent.map(message => message.requestId)).size, 3);
  assert.deepEqual(connection.serviceCheck(), { status: 'unknown', checkedAt: null });
  port.receive({ ...sent[2], requestId: sent[0].requestId, product: 'NetRuleRouter', service: 'negotiated' });
  assert.deepEqual(connection.serviceCheck(), { status: 'unknown', checkedAt: null });
  port.receive({ ...sent[2], product: 'NetRuleRouter', service: 'negotiated' });
  await ready;
  assert.equal(connection.serviceCheck().status, 'negotiated');
  assert.ok(Number.isFinite(connection.serviceCheck().checkedAt));
  port.disconnect();
  port.receive({ ...sent[2], product: 'NetRuleRouter', service: 'negotiated' });
  assert.deepEqual(connection.serviceCheck(), { status: 'unknown', checkedAt: null });
});

test('a repeated connection discards the old result even when the new probe times out', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const ports = [];
  const connection = createNativeConnection({ runtime: { connectNative() {
    const port = fakePort();
    ports.push(port);
    return port;
  } } });

  const ready = connection.connect();
  const previous = ports[0];
  answerHost(previous);
  const earlierReply = { ...previous.sent[2], product: 'NetRuleRouter', service: 'negotiated' };
  previous.receive(earlierReply);
  await ready;

  const retry = connection.connect();
  const current = ports[1];
  answerHost(current);
  current.receive(earlierReply);
  assert.deepEqual(connection.serviceCheck(), { status: 'unknown', checkedAt: null });
  t.mock.timers.tick(5000);
  assert.equal(await retry, 'host-responded-unverified');
  current.receive({ ...current.sent[2], product: 'NetRuleRouter', service: 'negotiated' });
  assert.deepEqual(connection.serviceCheck(), { status: 'unknown', checkedAt: null });
});
