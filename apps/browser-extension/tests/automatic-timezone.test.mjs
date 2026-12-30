import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';
import { createController, emptyState } from '../src/controller.js';
import { regionalTimezone, siteTimezone } from '../src/site-timezone.js';
import { siteSummary } from '../src/ui/site-summary.js';

const zone = 'America/Toronto';
const target = 'office.example';
const start = Date.UTC(2026, 11, 26, 12);
const exact = host => ({ host, kind: 'exact' });
const suffix = host => ({ host, kind: 'suffix' });
const rules = { defaultRoute: 'secondary', primary: [suffix('example'), exact('skip.a.example')],
  secondary: [exact(target), suffix('a.example'), exact('skip.a.example')] };

function harness(t, initial) {
  const entries = new Map([['unrelated', { id: 'unrelated', matches: [] }]]);
  const write = async scripts => {
    for (const script of scripts) entries.set(script.id, structuredClone(script));
  };
  let allowed = true;
  let stored = initial ? { profilesV1: initial } : {};
  let checkedAt = start;
  let policy = { channel: 'secondary', timezone: { state: 'configured', value: zone }, siteRules: rules };
  const connection = {
    serviceCheck: () => ({ status: 'negotiated', checkedAt }),
    status: () => 'host-responded-unverified', secondaryPolicy: () => structuredClone(policy),
    sitePolicy: async () => ({ ...policy, siteDecision: 'secondary' }),
    disconnect: () => { policy = null; },
  };
  const api = {
    runtime: { id: 'test', getManifest: () => ({ permissions: ['scripting'] }),
      getURL: path => 'data:text/plain,' + path },
    storage: { local: { get: async () => structuredClone(stored), set: async value => { stored = structuredClone(value); } } },
    permissions: { contains: async () => allowed },
    scripting: {
      getRegisteredContentScripts: async () => [...entries.values()],
      registerContentScripts: write, updateContentScripts: write,
      unregisterContentScripts: async ({ ids }) => ids.forEach(id => entries.delete(id)),
    },
    declarativeNetRequest: { getDynamicRules: async () => [], updateDynamicRules: async () => {} },
  };
  const controller = createController(api, () => 1, {}, connection);
  const send = message => controller.handle({ baseRevision: stored.profilesV1?.revision ?? 0, confirmed: true, ...message },
    { id: api.runtime.id, url: api.runtime.getURL('ui/options.html') });
  let now = start;
  t.mock.method(Date, 'now', () => now);
  async function render(host, time = now) {
    const matches = pattern => {
      const domain = pattern.slice(4, -2);
      return domain === '*' || domain === host || (domain.startsWith('*.')
        && (host === domain.slice(2) || host.endsWith(domain.slice(1))));
    };
    const window = {};
    window.top = window;
    const context = vm.createContext({ window, location: { hostname: host, protocol: 'https:' }, Date: { now: () => time } });
    const selected = [...entries.values()].filter(script => script.matches.some(matches) && !script.excludeMatches?.some(matches));
    assert.ok(selected.length <= 1, 'overlapping time zones on ' + host);
    for (const script of selected) {
      assert.equal(script.runAt, 'document_start');
      assert.equal(script.world, 'MAIN');
      assert.equal(script.allFrames, false);
      if (!script.id.startsWith('nrr-timezone-')) assert.equal(script.persistAcrossSessions, false);
      for (const path of script.js) {
        const code = await readFile(new URL('../dist/firefox/' + path, import.meta.url), 'utf8');
        vm.runInContext(code, context);
      }
    }
    return vm.runInContext('Intl.DateTimeFormat().resolvedOptions().timeZone', context);
  }
  return { api, controller, entries, send, render, enable: enabled => send({ type: 'setRegionalProfile', enabled }),
    loseTimestamp: () => { checkedAt = null; },
    now: value => { now = value; }, revoke: () => { allowed = false; },
    policy: value => { policy = value; checkedAt = now; } };
}

const system = Intl.DateTimeFormat().resolvedOptions().timeZone;

test('extended formatting needs opt-in for each scope and local overrides remain independent', async t => {
  const h = harness(t);
  const broad = () => [...h.entries.values()].find(s => s.id.startsWith('nrr-regional-timezone-'));
  const local = () => [...h.entries.values()].find(s => s.id.startsWith('nrr-timezone-'));
  await h.enable(true);
  assert.equal(broad().allFrames, false);
  await h.send({ type: 'setRegionalProfile', enabled: true, extendedTimezone: true, confirmTimezone: true });
  assert.equal(broad().allFrames, true);
  assert.ok(broad().js.at(-1).includes('extended/'));
  const profile = { host: target, languageMode: 'inherit', includeSubdomains: false, timezone: 'Asia/Tokyo' };
  await h.send({ type: 'saveProfile', profile });
  assert.equal(local().allFrames, false);
  await h.send({ type: 'saveProfile', profile: { ...profile, extendedTimezone: true } });
  await h.controller.recover();
  assert.equal(local().allFrames, true);
  assert.deepEqual((await h.send({type:'getState'})).localTimezones.registeredHosts, [target]);
  await h.send({ type: 'deleteProfile', host: target });
  assert.equal(local().allFrames, true);
  await h.send({ type: 'deleteSiteOverrides', host: target });
  assert.equal(local(), undefined);
  assert.equal(broad().allFrames, true);
  await h.enable(false);
  await h.enable(true);
  assert.equal(broad().allFrames, false);
});

test('a rejected scope change never leaves a persistent extended site script after a basic save', async t => {
  const h = harness(t);
  const profile = { host: target, languageMode: 'inherit', includeSubdomains: false, timezone: 'Asia/Tokyo' };
  await h.send({ type: 'saveProfile', profile: { ...profile, extendedTimezone: true } });
  const script = () => [...h.entries.values()].find(s => s.id.startsWith('nrr-timezone-'));
  assert.equal(script().allFrames, true);
  const write = h.api.scripting.registerContentScripts;
  const reject = async () => { throw Error('browser unavailable'); };
  h.api.scripting.updateContentScripts = h.api.scripting.registerContentScripts = reject;
  await assert.rejects(h.send({ type: 'saveProfile', profile }));
  assert.equal(script(), undefined);
  h.api.scripting.registerContentScripts = h.api.scripting.updateContentScripts = write;
  await h.controller.recover();
  assert.equal(script().allFrames, false);
  assert.equal(await h.render(target), 'Asia/Tokyo');
});

test('switching a shared profile to basic cannot report success when the previous script remains', async t => {
  const h = harness(t);
  const select = extendedTimezone => h.send({ type: 'setRegionalProfile', enabled: true, confirmTimezone: true, extendedTimezone });
  await select(true);
  const remove = h.api.scripting.unregisterContentScripts;
  h.api.scripting.unregisterContentScripts = async () => { throw Error('browser unavailable'); };
  await assert.rejects(select(false), /timezone_registration_failed/u);
  assert.equal((await h.send({type:'getState'})).regionalStatus, 'waiting');
  h.api.scripting.unregisterContentScripts = remove;
  await h.controller.syncRegionalProfile();
  assert.equal(await h.render(target), zone);
});

test('a language update error cannot keep wider frame coverage after it was revoked', async t => {
  const h = harness(t);
  const select = extendedTimezone => h.send({ type: 'setRegionalProfile', enabled: true, confirmTimezone: true, extendedTimezone });
  await select(true);
  h.api.declarativeNetRequest.updateDynamicRules = async () => { throw Error('language failed'); };
  await select(false).catch(() => {});
  assert.equal([...h.entries.values()].some(entry => entry.allFrames), false);
});

test('upgrading a language-only profile cannot start applying time zones without a new opt-in', async t => {
  const h = harness(t, { ...emptyState(), regionalEnabled: true, regionalHostConsent: true });
  await h.controller.recover();
  assert.equal(await h.render(target), system);
  assert.equal((await h.send({ type: 'getState' })).localTimezones.siteOnly, true);
  await h.enable(true);
  assert.equal(await h.render(target), zone);
});

test('permission for mixed host lookups on upgrade cannot authorize a time zone', async t => {
  const h = harness(t, { ...emptyState(), regionalEnabled: true });
  h.policy({ timezone: { state: 'configured', value: zone }, siteRules: { primary: [], secondary: [], omitted: 1 } });
  await h.controller.recover();
  await h.enable(true);
  await h.controller.trackSite(1, 'https://' + target);
  assert.equal((await h.send({ type: 'getState', hostname: target })).siteDecision, 'secondary');
  assert.equal(await h.render(target), system);
  await h.send({ type: 'setRegionalProfile', enabled: true, confirmTimezone: true });
  assert.equal(await h.render(target), zone);
});

test('a policy refresh between preview and consent cannot turn hostname consent into zone consent', async t => {
  const h = harness(t, { ...emptyState(), regionalEnabled: true });
  await h.controller.recover();
  await h.send({ type: 'setRegionalProfile', enabled: true, confirmTimezone: false });
  assert.equal(await h.render(target), system);
  assert.equal((await h.send({ type: 'getState' })).state.regionalHostConsent, true);
});

test('a lost permission check withdraws the existing registration even if the lookup rejects', async t => {
  const h = harness(t);
  await h.enable(true);
  assert.equal(await h.render(target), zone);
  h.api.permissions.contains = async () => { throw new Error('permission service unavailable'); };
  await h.controller.syncRegionalProfile().catch(() => {});
  assert.equal(await h.render(target), system);
  assert.notEqual((await h.send({ type: 'getState' })).regionalStatus, 'timezone_only');
});

test('losing the service timestamp cannot renew a previous time zone during a local sync', async t => {
  const h = harness(t);
  await h.enable(true);
  assert.equal(await h.render(target), zone);
  h.loseTimestamp();
  await h.controller.syncRegionalProfile();
  assert.equal(await h.render(target), system);
});

test('unreadable registrations cannot confirm cleanup and an alarm retries the failed removal', async t => {
  const h = harness(t);
  await h.enable(true);
  const read = h.api.scripting.getRegisteredContentScripts;
  h.api.scripting.getRegisteredContentScripts = async () => { throw new Error('unavailable'); };
  await assert.rejects(h.enable(false), /timezone_registration_failed/u);
  assert.equal((await h.send({ type: 'getState' })).regionalStatus, 'cleanup_pending');
  h.api.scripting.getRegisteredContentScripts = read;
  await h.controller.refreshRegionalConnection();
  assert.equal(await h.render(target), system);
  assert.equal((await h.send({ type: 'getState' })).regionalStatus, 'off');
});

test('one opt-in covers Secondary default and child rules without crossing Primary or local overrides', async t => {
  const h = harness(t);
  await h.controller.syncRegionalProfile();
  assert.equal(await h.render(target), system);
  await assert.rejects(h.send({ type: 'setRegionalProfile', enabled: true, confirmed: false }), /consent_required/u);
  await h.enable(true);
  assert.equal(await h.render('elsewhere.test'), zone);
  assert.equal(await h.render('shop.example'), system);
  assert.equal(await h.render('a.example'), zone);
  assert.equal(await h.render('sub.a.example'), zone);
  assert.equal(await h.render('skip.a.example'), system);
  assert.equal(await h.render(target), zone);
  await h.send({ type: 'setSiteTimezone', host: target, mode: 'manual', timezone: 'Asia/Tokyo' });
  assert.equal(await h.render(target), 'Asia/Tokyo');
  await h.send({ type: 'setSiteTimezone', host: target, mode: 'inherit' });
  assert.equal(await h.render(target), zone);
  const summary = siteSummary(target, await h.send({ type: 'getState' }));
  assert.equal(summary.timezone.source, 'regional');
  assert.equal(summary.timezone.status, 'registered');
  await h.enable(false);
  assert.equal(await h.render(target), system);
  assert.deepEqual([...h.entries.keys()], ['unrelated']);
});

test('new documents reject expired leases even without background cleanup or after a backwards clock jump', async t => {
  const h = harness(t);
  await h.enable(true);
  assert.equal(await h.render(target), zone);
  h.now(start + 65000);
  await h.controller.syncRegionalProfile();
  assert.equal(await h.render(target), zone);
  assert.equal(await h.render(target, start - 90000), system);
  h.now(start + 70001);
  assert.equal(await h.render(target), system);
  assert.notEqual((await h.send({ type: 'getState' })).regionalStatus, 'timezone_only');
});

test('a mixed decision expires on its own deadline and never applies to neighbours', async t => {
  const h = harness(t);
  h.policy({ timezone: { state: 'configured', value: zone }, siteRules: { primary: [], secondary: [], omitted: 1 } });
  await h.enable(true);
  await h.controller.trackSite(1, 'https://' + target);
  assert.equal(await h.render(target), zone);
  assert.equal(await h.render('child.' + target), system);
  assert.equal(await h.render(target, start + 45000), system);
  h.revoke();
  await h.controller.resetSiteDecisions();
  assert.equal(await h.render(target), system);
});

test('replacing a rule or losing NRR removes former coverage without deleting a manual site', async t => {
  const h = harness(t);
  await siteTimezone(h.api, 'special.test', 'Asia/Tokyo');
  await h.enable(true);
  assert.equal(await h.render(target), zone);
  h.policy({ timezone: { state: 'configured', value: 'Europe/Paris' },
    siteRules: { defaultRoute: 'primary', primary: [], secondary: [exact('only.test')] } });
  await h.controller.syncRegionalProfile();
  assert.equal(await h.render(target), system);
  assert.equal(await h.render('only.test'), 'Europe/Paris');
  h.policy(null);
  await h.controller.syncRegionalProfile();
  assert.equal(await h.render('only.test'), system);
  assert.equal(await h.render('special.test'), 'Asia/Tokyo');
});

test('a failed removal is visible and retryable instead of reporting automatic mode off', async t => {
  const h = harness(t);
  await h.enable(true);
  assert.equal(await h.render(target), zone);
  const remove = h.api.scripting.unregisterContentScripts;
  h.api.scripting.unregisterContentScripts = async () => {};
  await assert.rejects(h.enable(false), /timezone_registration_failed/u);
  assert.notEqual((await h.send({ type: 'getState' })).regionalStatus, 'off');
  h.api.scripting.unregisterContentScripts = remove;
  await h.controller.recover();
  assert.equal(await h.render(target), system);
});

test('a wrong execution world is rolled back without touching local registrations', async t => {
  const h = harness(t);
  await siteTimezone(h.api, 'special.test', 'Asia/Tokyo');
  const register = h.api.scripting.registerContentScripts;
  h.api.scripting.registerContentScripts = scripts => register(scripts.map(item => ({ ...item, world: 'ISOLATED' })));
  await assert.rejects(regionalTimezone(h.api, { timezone: zone, assignments: rules }), /timezone_registration_failed/u);
  assert.equal(await h.render('special.test'), 'Asia/Tokyo');
  assert.equal(await h.render(target), system);
});

test('retrying Disconnect after a failed regional cleanup clears the old time zone immediately', async t => {
  const h = harness(t);
  await siteTimezone(h.api, 'special.test', 'Asia/Tokyo');
  const preserved = [...h.entries.keys()];
  await h.enable(true);
  const regional = () => [...h.entries.keys()].some(id => id.startsWith('nrr-regional-timezone-'));
  assert.equal(regional(), true);
  const unregister = h.api.scripting.unregisterContentScripts;
  h.api.scripting.unregisterContentScripts = async () => { throw Error('browser unavailable'); };
  const disconnect = () => h.send({ type: 'disconnectNrr' });
  await assert.rejects(disconnect(), /timezone_registration_failed/u);
  assert.equal((await h.send({ type: 'getState' })).state.regionalEnabled, false);
  assert.equal(regional(), true);

  h.api.scripting.unregisterContentScripts = unregister;
  const result = await disconnect();
  assert.equal(regional(), false);
  assert.equal(result.regionalStatus, 'off');
  assert.deepEqual([...h.entries.keys()], preserved);
});
