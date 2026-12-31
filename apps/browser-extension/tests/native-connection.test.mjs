import assert from 'node:assert/strict';
import test from 'node:test';
import { createNativeConnection, readSecondaryPolicy } from '../src/native-connection.js';

function harness() {
  const listeners = {};
  let calls = 0;
  let sent;
  const port = {
    onMessage: { addListener: handler => { listeners.message = handler; } },
    onDisconnect: { addListener: handler => { listeners.disconnect = handler; } },
    postMessage: message => { sent = message; },
    disconnect: () => { listeners.disconnect?.(); },
  };
  const api = { runtime: { connectNative: () => { calls += 1; return port; } } };
  return { connection: createNativeConnection(api), api, listeners, get calls() { return calls; }, get sent() { return sent; } };
}

test('a disconnect reports the browser failure category without exposing its raw message', async () => {
  const h = harness();
  const result = h.connection.connect();
  h.api.runtime.lastError = { message: 'Specified native messaging host not found.' };
  h.listeners.disconnect();
  assert.equal(await result, 'unavailable');
  assert.equal(h.connection.failureReason(), 'not-found');
  h.connection.disconnect();
  assert.equal(h.connection.failureReason(), null);
});

test('one temporary unknown service response retries the read under the same consent', async () => {
  const h = harness();
  const result = h.connection.connect();
  h.listeners.message({
    type: 'hello', protocol: 1, requestId: h.sent.requestId, product: 'NetRuleRouter',
    service: 'unknown', policyReadVersion: 1,
  });
  const first = h.sent;
  completeServiceCheck(h, 'unknown');
  assert.equal(h.connection.status(), 'connecting');
  await new Promise(resolve => setTimeout(resolve, 600));
  assert.equal(h.sent.type, 'service-negotiate');
  assert.notEqual(h.sent.requestId, first.requestId);
  h.listeners.message({ ...first, product: 'NetRuleRouter', service: 'negotiated' });
  assert.equal(h.sent.type, 'service-negotiate', 'the old response must not trigger a policy read');
  completeServiceCheck(h, 'negotiated');
  assert.equal(h.sent.type, 'secondary-policy-get');
  h.listeners.message({ ...h.sent, policy: {
    version: 1, language: { state: 'unknown' },
    timezone: { state: 'configured', source: 'secondary', value: 'America/Toronto' },
  } });
  assert.equal(await result, 'host-responded-unverified');
  assert.equal(h.connection.secondaryPolicy().timezone.value, 'America/Toronto');
  assert.equal(h.calls, 1);
});

function completeHello(h) {
  h.listeners.message({
    type: 'hello', protocol: 1, requestId: h.sent.requestId, product: 'NetRuleRouter',
    service: 'unknown', capabilitiesVersion: 1,
  });
}

function capabilityReply(h, state = 'unknown') {
  return {
    type: 'capabilities', protocol: 1, requestId: h.sent.requestId,
    hostIdentity: 'unverified', service: 'unknown',
    capabilities: {
      language: { state, reason: 'not-reported' },
      timezone: { state, reason: 'not-reported' },
      webrtc: { state, reason: 'not-reported' },
    },
  };
}

function completeServiceCheck(h, service = 'unknown') {
  h.listeners.message({ ...h.sent, product: 'NetRuleRouter', service });
}

test('a concurrent check waits for the current host and service negotiation', async () => {
  const h = harness();
  const initial = h.connection.connect();
  const concurrent = h.connection.connect();
  completeHello(h);
  h.listeners.message(capabilityReply(h));
  completeServiceCheck(h, 'negotiated');

  assert.equal(await initial, 'host-responded-unverified');
  assert.equal(await concurrent, 'host-responded-unverified');
  assert.equal(h.connection.serviceCheck().status, 'negotiated');
  assert.equal(h.calls, 1);
});

test('disconnect settles every concurrent check and discards the old negotiation', async () => {
  const h = harness();
  const initial = h.connection.connect();
  completeHello(h);
  const concurrent = h.connection.connect();
  const stale = capabilityReply(h, 'applied');
  h.connection.disconnect();
  h.listeners.message(stale);

  assert.deepEqual(await Promise.all([initial, concurrent]), ['disconnected', 'disconnected']);
  assert.equal(h.connection.capabilityStates(), null);
  assert.equal(h.calls, 1);
});

test('Windows Chromium cannot select a legacy Chrome host that shadows the Yandex registration', async () => {
  for (const [scheme, os, expected] of [
    ['chrome-extension:', 'win', 'netrulerouter.chromium.v1'],
    ['chrome-extension:', 'linux', 'netrulerouter'],
    ['moz-extension:', 'win', 'netrulerouter'],
    ['moz-extension:', 'linux', 'netrulerouter'],
    ['chrome-extension:', undefined, null],
  ]) {
    const calls = [];
    const runtime = {
      getURL: () => scheme + '//example/',
      connectNative(name) { calls.push(name); throw new Error('host not installed'); },
    };
    const connection = createNativeConnection({ runtime }, os);
    assert.deepEqual(calls, []);
    assert.equal(await connection.connect(), 'unavailable');
    assert.deepEqual(calls, expected ? [expected] : [], scheme + ' ' + os);
  }
});

test('opening the extension never launches the native host without a request', () => {
  const h = harness();
  assert.equal(h.connection.status(), 'disconnected');
  assert.equal(h.calls, 0);
});

test('an unexpected native reply never appears as an established connection', async () => {
  const h = harness();
  const result = h.connection.connect();
  h.listeners.message({ type: 'hello', protocol: 1, requestId: 'wrong', product: 'NetRuleRouter', service: 'unknown' });
  assert.equal(await result, 'incompatible');
  assert.equal(h.connection.status(), 'incompatible');
});

test('a host response reports only an unverified host and losing it clears the status', async () => {
  const h = harness();
  const result = h.connection.connect();
  completeHello(h);
  h.listeners.message(capabilityReply(h));
  completeServiceCheck(h);
  assert.equal(await result, 'host-responded-unverified');
  assert.deepEqual(h.connection.capabilityStates(), { language: 'unknown', timezone: 'unknown', webrtc: 'unknown' });
  h.listeners.disconnect();
  assert.equal(h.connection.status(), 'unavailable');
});

test('a consented connection requests read-only capability assertions and clears them after disconnect', async () => {
  const h = harness();
  const result = h.connection.connect();
  const hello = h.sent;
  completeHello(h);
  assert.equal(h.sent.type, 'capabilities-get');
  assert.notEqual(h.sent.requestId, hello.requestId);
  const capabilities = {
    language: { state: 'supported', reason: 'available' },
    timezone: { state: 'unsupported', reason: 'unavailable' },
    webrtc: { state: 'applied', reason: 'reported' },
  };
  h.listeners.message({
    type: 'capabilities', protocol: 1, requestId: h.sent.requestId,
    hostIdentity: 'unverified', service: 'unknown', capabilities,
  });
  completeServiceCheck(h, 'unavailable');
  assert.equal(await result, 'host-responded-unverified');
  assert.deepEqual(h.connection.capabilityStates(), {
    language: 'supported', timezone: 'unsupported', webrtc: 'applied',
  });
  assert.equal(h.connection.serviceCheck().status, 'unavailable');
  h.listeners.disconnect();
  assert.equal(h.connection.capabilityStates(), null);
});

test('malformed, unsupported-version and miscorrelated native replies cannot publish a capability report', async () => {
  const mutations = [
    () => null,
    reply => ({ ...reply, requestId: 'stale-request' }),
    reply => ({ ...reply, protocol: 2 }),
    reply => ({ ...reply, hostIdentity: 'verified' }),
    reply => ({ ...reply, service: 'negotiated' }),
    reply => ({ ...reply, capabilities: { language: { state: 'applied', reason: 'reported' } } }),
    reply => ({ ...reply, capabilities: { ...reply.capabilities, webrtc: { state: 'future', reason: 'reported' } } }),
    reply => ({ ...reply, capabilities: { ...reply.capabilities, webrtc: { state: 'applied', reason: 'x'.repeat(65) } } }),
  ];
  for (const mutate of mutations) {
    const h = harness();
    const result = h.connection.connect();
    completeHello(h);
    h.listeners.message(mutate(capabilityReply(h)));
    assert.equal(await result, 'incompatible');
    assert.equal(h.connection.capabilityStates(), null);
  }
});

test('a late capability reply after explicit disconnect stays cleared', async () => {
  const h = harness();
  const result = h.connection.connect();
  completeHello(h);
  const reply = capabilityReply(h, 'applied');
  h.connection.disconnect();
  h.listeners.message(reply);
  assert.equal(await result, 'disconnected');
  assert.equal(h.connection.capabilityStates(), null);
});
test('secondary policy ignores other scopes and preserves unsupported choices as states', async () => {
  const { readSecondaryPolicy } = await import('../src/native-connection.js');
  const language = { state: 'configured', source: 'secondary', value: 'fr-CA' };
  const timezone = { state: 'follow-route', source: 'secondary' };
  assert.deepEqual(readSecondaryPolicy({ version: 1, language, timezone }), {
    language: { state: 'configured', value: 'fr-CA' }, timezone: { state: 'follow-route' },
  });
  assert.equal(readSecondaryPolicy({ version: 1, language: { ...language, source: 'global' }, timezone }), null);
});

test('an absent regional observation does not hide a configured language and time zone', () => {
  const report = readSecondaryPolicy({
    version: 1, channel: 'secondary', regionalSnapshot: null,
    language: { state: 'configured', source: 'secondary', value: 'fr-CA' },
    timezone: { state: 'configured', source: 'secondary', value: 'America/Toronto' },
  });
  assert.equal(report?.language.value, 'fr-CA');
  assert.equal(report?.timezone.value, 'America/Toronto');
});

test('an underscore in one NRR rule must not discard other browser assignments', () => {
  const siteRules = {
    revision: null, primary: [{ kind: 'exact', host: 'docs.example' }],
    secondary: [{ kind: 'suffix', host: '_project.test_.corp_1.example' }], omitted: 0,
  };
  const report = {
    version: 1, channel: 'secondary', language: { state: 'unknown' }, timezone: { state: 'unknown' },
    site_rules: siteRules,
  };
  assert.deepEqual(readSecondaryPolicy(report).siteRules, siteRules);
  for (const host of ['_a.example.', '_a..example', '-_a.example', 'a_-.example', '_A.example',
    '_a/path.example', '_a:8443', '_'.repeat(64) + '.example', ('_'.repeat(63) + '.').repeat(3) + '_'.repeat(62)]) {
    siteRules.secondary[0].host = host;
    assert.equal(readSecondaryPolicy(report).siteRules, undefined, host);
  }
});

test('mixed decisions must align with the same revision and cannot disagree about one name', () => {
  const sites = { revision: 'r1', omitted: 1, primary: [],
    secondary: [{ kind: 'exact', host: 'a.example' }, { kind: 'suffix', host: 'a.example' }],
    secondary_decisions: ['secondary', 'secondary'] };
  const read = change => readSecondaryPolicy({ version: 1, channel: 'secondary', language: { state: 'unknown' },
    timezone: { state: 'unknown' }, site_rules: { ...sites, ...change } }).siteRules;
  assert.deepEqual(read({}).secondaryDecisions, sites.secondary_decisions);
  for (const change of [{ revision: null }, { explicit_domains: true }, { default_route: 'primary' },
    { secondary_decisions: ['secondary'] }, { secondary_decisions: ['secondary', 'primary'] },
    { secondary_decisions: ['other', 'other'] }]) assert.equal(read(change), undefined);
});

test('the browser accepts bounded rule summaries for both connections without exposing other fields', () => {
  const report = {
    version: 1, channel: 'secondary',
    language: { state: 'unknown' }, timezone: { state: 'unknown' },
    site_rules: {
      revision: 'active-7', primary: [{ kind: 'exact', host: 'docs.example' }],
      secondary: [{ kind: 'suffix', host: 'media.example', hidden: 'discard' }],
      omitted: 2,
    },
  };
  assert.deepEqual(readSecondaryPolicy(report).siteRules, {
    revision: 'active-7', primary: [{ kind: 'exact', host: 'docs.example' }],
    secondary: [{ kind: 'suffix', host: 'media.example' }], omitted: 2,
  });
  report.site_rules.secondary[0].host = 'https://media.example/path';
  assert.equal(readSecondaryPolicy(report).siteRules, undefined);
  report.site_rules.secondary = Array.from({length: 513}, () => ({kind: 'exact', host: 'media.example'}));
  assert.equal(readSecondaryPolicy(report).siteRules, undefined);
});

test('secondary policy accepts a bounded current or stale regional snapshot', async () => {
  const { readSecondaryPolicy } = await import('../src/native-connection.js');
  const policy = readSecondaryPolicy({
    version: 1,
    language: { state: 'follow-route', source: 'secondary' },
    timezone: { state: 'follow-route', source: 'secondary' },
    channel: 'secondary',
    country: { state: 'unknown' },
    regionalSnapshot: {
      state: 'stale', ip: '192.0.2.1', family: 4,
      generation: 'a'.repeat(64), provider: 'ip2location.io',
      country: 'CY', timezone: 'Asia/Nicosia', observed_at: 123,
    },
  });
  assert.equal(policy.regionalSnapshot.state, 'stale');
  assert.equal(policy.regionalSnapshot.observedAt, 123);
  assert.equal(policy.regionalSnapshot.timezone, 'Asia/Nicosia');
  assert.equal(readSecondaryPolicy({
    version: 1,
    language: { state: 'follow-route', source: 'secondary' },
    timezone: { state: 'follow-route', source: 'secondary' },
    channel: 'secondary',
    regionalSnapshot: { state: 'current', ip: 'not-an-ip' },
  }), null);
});
