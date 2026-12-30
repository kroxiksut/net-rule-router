import assert from 'node:assert/strict';
import test from 'node:test';

const start = Date.parse('2026-01-01T10:00:00Z');
const id = n => String(n).padStart(24, '0');
const attempt = {
  state: 'RUNNING', browser: 'msedge.exe', loaded: true, family: 4, launcher_exit: 0,
  before: { id: id(1), port: 4000, sent: start, end: start + 5 },
  after: { id: id(3), port: 4002, sent: start + 500, end: start + 505 },
  ice: { gathering: true, complete: true, errors: [], ports: [4001], srflx: 1 },
  owner: { port: 4001, image: 'msedge.exe', pid: 82, browser: 80, parent: 80,
    created: start - 100, browserStart: start - 200, sample: start + 550, bind: '0.0.0.0' },
};
const bindings = [1, 2, 3].map(n => ({ kind: 'binding', port: 3999 + n, transaction: id(n) }));
const frames = bindings.flatMap(row => ['request', 'response'].map(direction =>
  ({ ...row, kind: 'frame', direction })));
const peer = [
  { kind: 'ready', port: 34978 }, ...bindings, ...frames,
  { kind: 'observer', captured: 6, received: 6, dropped: 0, matched: true },
  { kind: 'rollback', errors: 0 }, { kind: 'closed' },
];
const events = [0, 100, 500].map((ms, i) => [
  '5156', new Date(start + ms).toISOString(), i === 1 ? 'msedge.exe' : 'python.exe',
  i === 1 ? '82' : '99', '198.51.100.2', String(4000 + i), '203.0.113.213', '34978',
  '17', '70448', '48', 'Unknown', '4',
].join(' '));
const expected = { source: '198.51.100.2', destination: '203.0.113.213', port: 34978, index: 4 };

test('a matched STUN exchange on Secondary does not prove a specific NRR rule', async () => {
  const { verifyWindow } = await import('./verify-window.mjs');
  const result = verifyWindow(attempt, peer, events, expected);
  assert.equal(result.observation, 'allowed-on-expected-interface');
  assert.equal(result.filterId, '70448');
  assert.equal(result.policyAttribution, 'unverified');
});

test('wrong interface, PID reuse, another destination, lost frames or ambiguous allow cannot pass', async () => {
  const { verifyWindow } = await import('./verify-window.mjs');
  for (const [field, replacement] of [[12, '2'], [3, '84'], [6, '203.0.113.215'], [0, '5157'],
    [1, new Date(start - 1000).toISOString()]]) {
    const changed = [...events];
    const parts = changed[1].split(' ');
    parts[field] = replacement;
    changed[1] = parts.join(' ');
    assert.throws(() => verifyWindow(attempt, peer, changed, expected));
  }
  assert.throws(() => verifyWindow(attempt, peer, [...events, events[1]], expected));
  assert.throws(() => verifyWindow(attempt, peer.filter(row => row !== frames[2]), events, expected));
  assert.throws(() => verifyWindow(attempt, peer, events.slice(1), expected));
});
