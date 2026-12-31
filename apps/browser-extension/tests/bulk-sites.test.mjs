import assert from 'node:assert/strict';
import test from 'node:test';
import { createController, emptyState, validateState } from '../src/controller.js';
import { MAX_SITE_PROFILES } from '../src/profile-transfer.js';
import * as sites from '../src/ui/site-list.js';

const { filterSites, siteRows } = sites;

const hosts = ['one.example.org', 'two.example.org'];
const named = { name: 'Québec', languageMode: 'manual', language: 'fr-CA', timezone: 'America/Toronto' };
const manual = host => ({ host, includeSubdomains: false, languageMode: 'manual', language: 'de' });

function fixture(t, initial = emptyState()) {
  let state = initial;
  const live = { rules: [], zones: [], denied: null, broken: false };
  t.mock.method(globalThis, 'fetch', async () => ({ ok: true, text: async () => 'script' }));
  const api = {
    runtime: { id: 'bulk', getURL: path => 'moz-extension://bulk/' + path,
      getManifest: () => ({ permissions: ['scripting'] }) },
    storage: { local: { get: async () => ({ profilesV1: structuredClone(state) }),
      set: async value => { state = structuredClone(value.profilesV1); } } },
    permissions: { contains: async ({ origins }) => !origins?.includes(live.denied) },
    declarativeNetRequest: {
      getDynamicRules: async () => live.rules, updateDynamicRules: async data => { live.rules = data.addRules; },
    },
    scripting: {
      getRegisteredContentScripts: async () => [...live.zones],
      unregisterContentScripts: async ({ ids }) => {
        if (live.broken) throw new Error('registration busy');
        live.zones = live.zones.filter(zone => !ids.includes(zone.id));
      },
      registerContentScripts: async entries => live.zones.push(...entries),
      updateContentScripts: async entries => {
        live.zones = live.zones.map(zone => entries.find(item => item.id === zone.id) ?? zone);
      },
    },
  };
  const restart = () => createController(api, (site, global) => site || global, { webRtc: false });
  const controller = restart();
  const sender = { id: 'bulk', url: api.runtime.getURL('ui/options.html') };
  const send = (type, data) => controller.handle({ type, confirmed: true, baseRevision: state.revision, ...data }, sender);
  const bulk = (action, data) => send('bulkSiteProfiles', { action, hosts, ...data });
  return { send, bulk, live, restart, read: () => state };
}

test('pause removes both overrides, follows template edits offline and resumes only with current grants', async t => {
  const h = fixture(t);
  const { id } = await h.send('saveNamedProfile', { profile: named });
  await h.send('assignNamedProfile', { id, hosts });
  const original = h.read().profiles;
  assert.equal(h.live.zones.length, 2);
  h.live.denied = '*://two.example.org/*';
  await h.bulk('pause');
  assert.deepEqual(h.read().pausedProfiles, original);
  assert.deepEqual(h.read().profiles, []);
  await h.restart().recover();
  assert.deepEqual(h.live.zones, []);
  assert.deepEqual(h.live.rules, []);
  const baseRevision = h.read().revision;
  await h.send('saveNamedProfile', { profile: { ...named, id, language: 'ja', timezone: 'Asia/Tokyo' } });
  assert.ok(h.read().pausedProfiles.every(site => site.language === 'ja' && site.timezone === 'Asia/Tokyo'));
  assert.equal(h.live.zones.length, 0);
  const before = h.read();
  await assert.rejects(h.bulk('resume', { baseRevision }), /conflict/);
  await assert.rejects(h.bulk('resume'), /permission_required/);
  assert.deepEqual(h.read(), before);
  assert.deepEqual(h.live.rules, []);
  h.live.denied = null;
  await h.bulk('resume');
  assert.equal(h.live.zones.length, 2);
  assert.deepEqual(h.live.rules.map(r => r.action.requestHeaders[0].value), ['ja', 'ja']);
  await h.bulk('pause', { hosts: [hosts[0]] });
  await h.send('deleteNamedProfile', { id });
  assert.equal(h.read().pausedProfiles[0].namedProfileId, undefined);
  await h.bulk('delete');
  assert.deepEqual(h.read().profiles, []);
  assert.equal(h.read().pausedProfiles?.length ?? 0, 0);
  assert.deepEqual(h.live.zones, []);
  assert.deepEqual(h.live.rules, []);
});

test('mixed NRR selections never create local exceptions, delete checks consent and stale targets', async t => {
  const initial = { ...emptyState(), profiles: hosts.map(manual), regionalEnabled: true, regionalHostConsent: true };
  const h = fixture(t, initial);
  await assert.rejects(h.bulk('delete', { confirmed: false }), /consent_required/);
  await assert.rejects(h.bulk('delete', { hosts: [hosts[0], 'only-in-nrr.test'] }), /conflict/);
  await assert.rejects(h.bulk('pause', { hosts: [hosts[0], hosts[0].toUpperCase()] }), /invalid_request/);
  await assert.rejects(h.bulk('resume'), /conflict/);
  assert.deepEqual(h.read(), initial);
  await h.bulk('pause');
  await h.bulk('delete');
  assert.deepEqual(h.read().profiles, []);
  assert.equal(h.read().regionalEnabled, true);
  assert.equal(h.read().regionalHostConsent, true);
});

test('a paused site counts toward capacity and a replacement cannot revive an older copy', async t => {
  const pausedProfiles = Array.from({ length: MAX_SITE_PROFILES }, (_, index) => manual(index + '.example.org'));
  const initial = { ...emptyState(), pausedProfiles };
  assert.throws(() => validateState({ ...initial, pausedProfiles: [manual(hosts[0])], profiles: [manual(hosts[0])] }), /storage_corrupt/);
  assert.throws(() => validateState({ ...initial, profiles: [manual(hosts[0])] }), /storage_corrupt/);
  const h = fixture(t, initial);
  await assert.rejects(h.send('saveProfile', { profile: manual(hosts[0]) }), /too_many_profiles/);
  const { id } = await h.send('saveNamedProfile', { profile: { name: 'System', languageMode: 'system' } });
  const host = pausedProfiles[0].host;
  await h.send('assignNamedProfile', { id, hosts: [host] });
  assert.equal(h.read().pausedProfiles.length, MAX_SITE_PROFILES - 1);
  assert.equal(h.read().profiles[0].namedProfileId, id);
  await assert.rejects(h.bulk('resume', { hosts: [host] }), /conflict/);
});

test('interrupted time zone cleanup stays recoverable when the site is paused', async t => {
  const h = fixture(t);
  const { id } = await h.send('saveNamedProfile', { profile: named });
  await h.send('assignNamedProfile', { id, hosts });
  h.live.broken = true;
  assert.equal((await h.bulk('pause')).pending, true);
  assert.deepEqual(h.read().pendingTimezones, hosts);
  h.live.broken = false;
  await h.restart().recover();
  assert.deepEqual(h.live.zones, []);
  assert.equal(h.read().pending, false);
  assert.equal(h.read().pausedProfiles.length, 2);
});

test('a paused exception stays searchable with the channel, but a pure NRR entry is never paused', () => {
  const rows = siteRows([], { secondary: hosts.map(host => ({ kind: 'exact', host })) }, [], [manual(hosts[0])]);
  assert.deepEqual(filterSites(rows, 'paused', 'de').map(row => row.host), [hosts[0]]);
  assert.equal(filterSites(rows, 'local', '')[0].paused, true);
  assert.equal(filterSites(rows, 'secondary', '').length, 2);
});

test('revocation elsewhere cannot block saving a pause or removing its zone, and incomplete removal is visible', async t => {
  const h = fixture(t);
  const { id } = await h.send('saveNamedProfile', { profile: named });
  await h.send('assignNamedProfile', { id, hosts });
  h.live.denied = '*://two.example.org/*';
  const result = await h.bulk('pause', { hosts: [hosts[0]] });
  assert.equal(result.pending, true);
  assert.equal(h.read().pendingLanguage, true);
  assert.equal(h.read().pausedProfiles[0].host, hosts[0]);
  assert.equal(h.live.zones.length, 1);
  assert.equal(sites.pausePending(h.read(), hosts[0]), true);
  h.live.denied = null;
  await h.restart().recover();
  assert.equal(h.live.rules.length, 1);
  assert.equal(sites.pausePending(h.read(), hosts[0]), false);
  assert.equal(sites.pausePending({ pendingTimezones: hosts }, hosts[0]), true);
});
