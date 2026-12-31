import test from 'node:test';
import assert from 'node:assert/strict';
import { createController, emptyState, validateState } from '../src/controller.js';

const canada = { name: ' Canada ', languageMode: 'manual', language: 'fr-ca', timezone: 'America/Toronto' };
const hosts = ['news.example.org', 'work.example.org'];
function fixture(t) {
  let state = emptyState();
  let rules = [];
  let scripts = [];
  let denied;
  let broken;
  let reads = 0;
  t.mock.method(globalThis, 'fetch', async () => ({ ok: true, text: async () => 'script' }));
  const api = {
    runtime: { id: 'named', getURL: path => 'moz-extension://named/' + path,
      getManifest: () => ({ permissions: ['scripting'] }) },
    storage: { local: { get: async () => ({ profilesV1: structuredClone(state) }),
      set: async value => { state = structuredClone(value.profilesV1); } } },
    permissions: { contains: async ({ origins }) => {
      reads++;
      return !origins?.includes('*://' + denied + '/*');
    } },
    declarativeNetRequest: {
      getDynamicRules: async () => rules, updateDynamicRules: async data => { rules = data.addRules; },
    },
    scripting: {
      getRegisteredContentScripts: async () => [...scripts],
      unregisterContentScripts: async ({ ids }) => { scripts = scripts.filter(s => !ids.includes(s.id)); },
      registerContentScripts: async entries => {
        if (broken) throw new Error('registration failed');
        scripts.push(...entries);
      },
      updateContentScripts: async entries => {
        scripts = scripts.map(s => entries.find(e => e.id === s.id) ?? s);
      },
    },
  };
  const restart = () => createController(api, (site, global) => site || global, { webRtc: false });
  const controller = restart();
  const sender = { id: 'named', url: api.runtime.getURL('ui/options.html') };
  const send = (type, data) => controller.handle({ type, confirmed: true, baseRevision: state.revision, ...data }, sender);
  return { send, restart, save: profile => send('saveNamedProfile', { profile }),
    assign: id => send('assignNamedProfile', { hosts, id }), read: () => state,
    scripts: () => scripts, rules: () => rules, reads: () => reads,
    deny: host => { denied = host; }, breakRegistration: value => { broken = value; } };
}

test('saving a profile never changes the browser until assigned, then edits follow only linked sites', async t => {
  const h = fixture(t);
  const { id } = await h.save(canada);
  assert.ok(id);
  assert.equal(h.reads(), 0);
  assert.equal(h.read().namedProfiles[0].name, 'Canada');
  assert.equal(h.read().profiles.length, 0);
  assert.equal((await h.assign(id)).pending, false);
  assert.equal(h.scripts().length, 2);
  assert.deepEqual(h.rules().map(r => r.action.requestHeaders[0].value), ['fr-CA', 'fr-CA']);
  await h.restart().recover();
  await h.send('saveProfile', { profile: { host: hosts[0], includeSubdomains: false,
    languageMode: 'manual', language: 'de' } });
  await h.save({ ...canada, id, timezone: 'Asia/Tokyo', language: 'ja', extendedTimezone: true });
  const [first, second] = h.read().profiles;
  assert.equal(first.language, 'de');
  assert.equal(first.timezone, 'America/Toronto');
  assert.equal(first.namedProfileId, undefined);
  assert.equal(second.language, 'ja');
  assert.equal(second.timezone, 'Asia/Tokyo');
  assert.equal(second.extendedTimezone, true);
  assert.equal(second.namedProfileId, id);
  assert.equal(h.scripts().filter(s => s.js[0].includes('Tokyo')).length, 1);
  const file = await h.send('exportSiteExceptions');
  assert.ok(!file.text.includes(id));
  await h.send('deleteNamedProfile', { id });
  assert.equal(h.read().profiles[1].namedProfileId, undefined);
  assert.equal(h.read().profiles[1].language, 'ja');
  await h.send('deleteSiteOverrides', { host: hosts[1] });
  assert.equal(h.scripts().length, 1);
  assert.equal(h.rules().length, 1);
});

test('one denied site or a stale preview cannot partly overwrite a linked group', async t => {
  const h = fixture(t);
  const { id } = await h.save(canada);
  const before = structuredClone(h.read());
  h.deny(hosts[1]);
  await assert.rejects(h.assign(id), /permission_required/);
  assert.deepEqual(h.read(), before);
  assert.deepEqual(h.scripts(), []);
  assert.deepEqual(h.rules(), []);
  h.deny();
  await h.assign(id);
  await assert.rejects(h.send('deleteNamedProfile', { id, baseRevision: before.revision }), /conflict/);
  const linked = structuredClone(h.read());
  h.deny(hosts[0]);
  await assert.rejects(h.save({ ...canada, id, language: 'es' }), /permission_required/);
  assert.deepEqual(h.read(), linked);
  await h.save({ ...canada, id, name: 'Québec' });
  assert.equal(h.read().namedProfiles[0].name, 'Québec');
});

test('a failed zone registration stays pending across restart, clearing the zone removes both scripts', async t => {
  const h = fixture(t);
  const { id } = await h.save(canada);
  h.breakRegistration(true);
  assert.equal((await h.assign(id)).pending, true);
  assert.deepEqual(h.read().pendingTimezones, hosts);
  h.breakRegistration(false);
  await h.restart().recover();
  assert.equal(h.scripts().length, 2);
  assert.equal(h.read().pending, false);
  await h.save({ id, name: 'Summer', languageMode: 'system' });
  assert.equal(h.scripts().length, 0);
  assert.equal(h.read().profiles[0].timezone, undefined);
});

test('invalid names, duplicate assignments and broken stored links never redirect a group', async t => {
  const h = fixture(t);
  await assert.rejects(h.save({ ...canada, name: '   ' }), /invalid_named_profile/);
  await assert.rejects(h.save({ ...canada, languageMode: 'route' }), /invalid_named_profile/);
  const { id } = await h.save(canada);
  await assert.rejects(h.save({ ...canada, name: 'CANADA' }), /named_profile_exists/);
  await assert.rejects(h.send('assignNamedProfile', { id, hosts: [hosts[0], hosts[0].toUpperCase()] }), /invalid_request/);
  await assert.rejects(h.send('assignNamedProfile', { id, hosts, confirmed: false }), /consent_required/);
  await h.assign(id);
  const corrupt = structuredClone(h.read());
  corrupt.profiles[0].namedProfileId = 'dangling';
  assert.throws(() => validateState(corrupt), /storage_corrupt/);
  corrupt.profiles[0].namedProfileId = id;
  corrupt.profiles[0].language = 'de';
  assert.throws(() => validateState(corrupt), /storage_corrupt/);
});
