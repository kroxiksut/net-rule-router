import assert from 'node:assert/strict';
import test from 'node:test';
import { createController, emptyState } from '../src/controller.js';

const original = { name: 'Paris', languageMode: 'manual', language: 'fr', timezone: 'Europe/Paris' };
const changed = { ...original, name: 'PARIS', language: 'fr-CA', timezone: 'America/Toronto', extendedTimezone: true };
const tokyo = { name: 'Tokyo', languageMode: 'inherit', timezone: 'Asia/Tokyo' };
const encode = profiles => JSON.stringify({ format: 'nrr-regional-profiles', version: 1, profiles });

function harness(initial = [{ ...original, id: 'existing' }]) {
  const { name, ...values } = original;
  const profiles = [{ ...values, host: 'private.example', namedProfileId: 'existing', includeSubdomains: false }];
  const state = { ...emptyState(), namedProfiles: initial, profiles };
  let saved = structuredClone(state);
  let writes = 0;
  const api = {
    runtime: { id: 'test', getURL: path => 'moz-extension://test/' + path },
    storage: { local: {
      get: async () => ({ profilesV1: structuredClone(saved) }),
      set: async value => { saved = structuredClone(value.profilesV1); writes++; },
    } },
  };
  const controller = createController(api, () => assert.fail('an import must not apply site settings'));
  const sender = { id: api.runtime.id, url: api.runtime.getURL('ui/options.html') };
  return {
    send: fields => controller.handle({
      type: 'importNamedProfiles', confirmed: true, baseRevision: 0,
      text: encode([changed, tokyo]), names: ['Tokyo'], ...fields,
    }, sender),
    state, get saved() { return saved; }, get writes() { return writes; },
  };
}

test('importing selected names adds only library entries, never replacing an existing site or its profile', async () => {
  const h = harness();
  await h.send({ names: ['PARIS', 'Tokyo'] });
  assert.equal(h.writes, 1);
  assert.deepEqual(h.saved.profiles, h.state.profiles);
  assert.equal(h.saved.revision, 1);
  const [existing, copy, newProfile] = h.saved.namedProfiles;
  assert.deepEqual(existing, h.state.namedProfiles[0]);
  assert.equal(copy.name, 'PARIS (2)');
  assert.equal(copy.extendedTimezone, true);
  assert.equal(newProfile.name, 'Tokyo');
  assert.equal(new Set(h.saved.namedProfiles.map(profile => profile.id)).size, 3);
  await assert.rejects(h.send({}), /conflict/u);
  assert.equal(h.writes, 1);
});

test('skipping the conflict leaves a linked site untouched and never requests permissions', async () => {
  const h = harness();
  await assert.rejects(h.send({ confirmed: false }), /consent_required/u);
  await h.send({});
  assert.deepEqual(h.saved.namedProfiles.map(p => p.name), ['Paris', 'Tokyo']);
  assert.deepEqual(h.saved.profiles, h.state.profiles);
  assert.equal(h.writes, 1);
});

test('a late conflict, duplicate selection or invalid record rejects the entire import', async () => {
  const h = harness();
  await assert.rejects(h.send({ names: ['Tokyo', 'gone'] }), /invalid_request/u);
  await assert.rejects(h.send({ names: ['Tokyo', 'Tokyo'] }), /invalid_request/u);
  await assert.rejects(h.send({ names: ['Paris'], text: encode([original]) }), /invalid_request/u);
  await assert.rejects(h.send({ text: encode([tokyo, { ...changed, id: 'existing' }]) }), /import_invalid/u);
  assert.equal(h.writes, 0);
});

test('an almost full library never accepts just the first row of a larger selection', async () => {
  const h = harness([{ ...original, id: 'existing' }, ...Array.from({ length: 30 }, (_, i) =>
    ({ ...original, id: 'p' + i, name: 'Saved ' + i }))]);
  await assert.rejects(h.send({ names: ['PARIS', 'Tokyo'] }), /too_many_named_profiles/u);
  assert.equal(h.writes, 0);
  await h.send({});
  assert.equal(h.saved.namedProfiles.length, 32);
});
