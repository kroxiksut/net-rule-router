import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { decideSiteRegion, rememberMismatch, savedMismatch } from '../src/site-region.js';

const profile = {
  channel: 'secondary', country: { state: 'unknown' },
  timezone: { state: 'configured', value: 'Asia/Nicosia' },
};
const input = { host: 'b.example', profile, choice: { timezone: 'America/Toronto' } };
const changed = { ...profile, timezone: { state: 'configured', value: 'Europe/Paris' } };

test('a Toronto override is never presented as following the Cyprus exit', () => {
  assert.deepEqual(decideSiteRegion({ ...input, mode: 'follow' }), {
    status: 'conflict', timezone: 'Asia/Nicosia', acknowledgement: null,
  });
  assert.equal(decideSiteRegion({ ...input, mode: 'follow', choice: {} }).status, 'ready');
  assert.equal(decideSiteRegion({ ...input, host: 'c.example', mode: 'follow', choice: {} }).timezone, 'Asia/Nicosia');
  assert.deepEqual(decideSiteRegion({ ...input, host: 'a.example', mode: 'inherit' }), { status: 'inherit' });
});

test('a remembered manual mismatch does not carry to a changed channel profile, site or override', () => {
  const decision = decideSiteRegion({ ...input, mode: 'manual' });
  const saved = { ...input, mode: 'manual', remembered: decision.acknowledgement };
  assert.equal(decision.status, 'conflict');
  assert.equal(decideSiteRegion(saved).status, 'acknowledged');
  assert.equal(decideSiteRegion({ ...saved, profile: changed }).status, 'conflict');
  assert.equal(decideSiteRegion({ ...saved, profile: {
    ...profile, country: { state: 'configured', value: 'CY' },
  } }).status, 'conflict');
  assert.equal(decideSiteRegion({ ...saved, choice: { timezone: 'America/New_York' } }).status, 'conflict');
  assert.equal(decideSiteRegion({ ...saved, host: 'a.example' }).status, 'conflict');
});

test('loss of evidence preserves manual operation but forbids automatic region selection', () => {
  assert.equal(decideSiteRegion({ ...input, mode: 'follow', profile: null }).status, 'exit-unknown');
  assert.equal(decideSiteRegion({ ...input, mode: 'manual', profile: null }).status, 'manual-unverified');
});

test('a change in current observed country requires new confirmation even within one exit generation', () => {
  const regionalSnapshot = { state: 'current', country: 'CY', generation: 'a'.repeat(64),
    observedAt: 100, ip: '192.0.2.1', timezone: 'Asia/Nicosia' };
  const current = { ...input, mode: 'manual', profile: { ...profile, regionalSnapshot } };
  const remembered = decideSiteRegion(current).acknowledgement;
  const compare = changes => decideSiteRegion({ ...current, remembered,
    profile: { ...profile, regionalSnapshot: { ...regionalSnapshot, ...changes } } }).status;
  assert.equal(compare({ observedAt: 200 }), 'acknowledged');
  assert.equal(compare({ ip: '192.0.2.2' }), 'acknowledged');
  assert.equal(compare({ country: 'GR' }), 'conflict');
});

test('changing the source of the same timezone requires new confirmation', () => {
  const regionalSnapshot = { state: 'current', country: 'CY', generation: 'a'.repeat(64), timezone: 'Asia/Nicosia' };
  const configured = { ...profile, regionalSnapshot };
  const followRoute = { ...configured, timezone: { state: 'follow-route' } };
  const current = { ...input, mode: 'manual', profile: configured };
  const remembered = decideSiteRegion(current).acknowledgement;
  assert.equal(decideSiteRegion({ ...current, remembered, profile: followRoute }).status, 'conflict');
  const observed = decideSiteRegion({ ...current, profile: followRoute }).acknowledgement;
  assert.equal(decideSiteRegion({ ...current, remembered: observed }).status, 'conflict');
});

test('changes to an already stale country do not affect a configured-zone confirmation', () => {
  const regionalSnapshot = { state: 'stale', country: 'CY', generation: 'a'.repeat(64), timezone: 'Asia/Nicosia' };
  const current = { ...input, mode: 'manual', profile: { ...profile, regionalSnapshot } };
  const remembered = decideSiteRegion(current).acknowledgement;
  const changed = { ...profile, regionalSnapshot: { ...regionalSnapshot, country: 'GR' } };
  assert.equal(decideSiteRegion({ ...current, remembered, profile: changed }).status, 'acknowledged');
});

test('only an explicit manual conflict can be remembered through storage', async () => {
  const data = {};
  const storage = { get: async () => ({ ...data }), set: async value => Object.assign(data, value) };
  assert.equal(await rememberMismatch(storage, { ...input, mode: 'follow' }), false);
  assert.equal(await savedMismatch(storage, input.host), null);
  assert.equal(await rememberMismatch(storage, { ...input, mode: 'manual' }), true);
  const remembered = await savedMismatch(storage, input.host);
  assert.equal(decideSiteRegion({ ...input, mode: 'manual', remembered }).status, 'acknowledged');
  assert.equal(decideSiteRegion({ ...input, mode: 'manual', remembered, profile: changed }).status, 'conflict');
  assert.equal(decideSiteRegion({ ...input, mode: 'inherit', remembered }).status, 'inherit');
});

test('remembering a second site does not forget the first site', async () => {
  const data = {};
  const storage = { get: async () => ({ ...data }), set: async value => Object.assign(data, value) };
  const first = { ...input, mode: 'manual' };
  const second = { ...first, host: 'c.example' };
  await rememberMismatch(storage, first);
  await rememberMismatch(storage, second);
  assert.equal(decideSiteRegion({ ...first, remembered: await savedMismatch(storage, first.host) }).status, 'acknowledged');
  assert.equal(decideSiteRegion({ ...second, remembered: await savedMismatch(storage, second.host) }).status, 'acknowledged');
  assert.equal(decideSiteRegion({ ...first, mode: 'inherit', remembered: await savedMismatch(storage, first.host) }).status, 'inherit');
  assert.equal(decideSiteRegion({ ...second, profile: null }).status, 'manual-unverified');
  assert.equal(decideSiteRegion({ ...second, mode: 'inherit', remembered: await savedMismatch(storage, second.host) }).status, 'inherit');
});

test('configured policy is not described as an observed exit', async () => {
  for (const locale of ['en', 'ru']) {
    const path = new URL(`../src/_locales/${locale}/messages.json`, import.meta.url);
    const messages = JSON.parse(await readFile(path, 'utf8'));
    assert.doesNotMatch(messages.nrr_compare_manual_timezone.message, /observed exit|наблюдаемым выходом/iu);
  }
});
