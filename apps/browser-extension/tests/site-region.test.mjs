import test from 'node:test';
import assert from 'node:assert/strict';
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

test('only an explicit manual conflict can be remembered through storage', async () => {
  const data = {};
  const storage = { get: async () => ({ ...data }), set: async value => Object.assign(data, value) };
  assert.equal(await rememberMismatch(storage, { ...input, mode: 'follow' }), false);
  assert.equal(await savedMismatch(storage), null);
  assert.equal(await rememberMismatch(storage, { ...input, mode: 'manual' }), true);
  const remembered = await savedMismatch(storage);
  assert.equal(decideSiteRegion({ ...input, mode: 'manual', remembered }).status, 'acknowledged');
  assert.equal(decideSiteRegion({ ...input, mode: 'manual', remembered, profile: changed }).status, 'conflict');
  assert.equal(decideSiteRegion({ ...input, mode: 'inherit', remembered }).status, 'inherit');
});
