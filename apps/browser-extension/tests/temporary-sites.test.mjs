import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';
import { createController } from '../src/controller.js';
import { siteSummary } from '../src/ui/site-summary.js';

const host = 'shop.example.org';
const sender = { id: 'nrr', url: 'moz-extension://nrr/ui/popup.html' };
const resolveMode = (site, global) => site || global;

function harness(t, regional = false) {
  const start = Date.UTC(2026, 11, 30, 11);
  t.mock.method(Date, 'now', () => now);
  let now = start;
  let stored = {};
  let rules = [];
  let session = [];
  let allowed = true;
  let alarmUnavailable = false;
  let writeUnavailable = false;
  const alarms = new Map();
  const scripts = new Map();
  const permissions = [];
  const api = {
    runtime: {
      id: sender.id,
      getManifest: () => ({ permissions: ['scripting'] }),
      getURL: path => /timezones\/|^regional\//u.test(path) ? `data:text/plain,${path}` : `moz-extension://nrr/${path}`,
    },
    storage: { local: {
      get: async () => structuredClone(stored),
      set: async value => {
        if (writeUnavailable) throw new Error('injected storage write failure');
        stored = structuredClone(value);
      },
    } },
    permissions: { contains: async scope => {
      permissions.push(scope);
      if (allowed instanceof Error) throw allowed;
      return allowed;
    } },
    alarms: {
      get: async name => alarms.has(name) ? { periodInMinutes: alarms.get(name) } : undefined,
      create: async (name, { when, periodInMinutes }) => {
        if (alarmUnavailable) throw new Error('injected alarm failure');
        alarms.set(name, when ?? periodInMinutes);
      },
      clear: async name => alarms.delete(name),
    },
    declarativeNetRequest: {
      getDynamicRules: async () => rules,
      updateDynamicRules: async ({ addRules }) => { rules = addRules; },
      getSessionRules: async () => session,
      updateSessionRules: async ({ removeRuleIds, addRules }) => {
        session = [...session.filter(rule => !removeRuleIds.includes(rule.id)), ...addRules];
      },
    },
    scripting: {
      getRegisteredContentScripts: async () => [...scripts.values()],
      registerContentScripts: async entries => entries.forEach(entry => scripts.set(entry.id, entry)),
      updateContentScripts: async entries => entries.forEach(entry => scripts.set(entry.id, entry)),
      unregisterContentScripts: async ({ ids }) => ids.forEach(id => scripts.delete(id)),
    },
  };
  const policy = { language: { state: 'configured', value: 'fr' },
    timezone: { state: 'configured', value: 'Europe/Paris' },
    siteRules: { revision: 'regional1', defaultRoute: 'secondary', omitted: 0, primary: [], secondary: [] } };
  const connection = regional ? {
    status: () => 'host-responded-unverified',
    disconnect() {},
    secondaryPolicy: () => policy,
    serviceCheck: () => ({ status: 'negotiated', checkedAt: Date.now() }),
  } : null;
  const make = () => createController(api, resolveMode, { webRtc: true }, connection);
  return {
    controller: make(), make, alarms, scripts, permissions, start, connection,
    failAlarms: () => { alarmUnavailable = true; },
    failWrites: value => { writeUnavailable = value; },
    stored: () => structuredClone(stored.profilesV1),
    grant: value => { allowed = value; },
    advance: milliseconds => { now += milliseconds; },
    revision: () => stored.profilesV1?.revision ?? 0,
    language: domain => (allowed ? [...rules, ...session] : [])
      .filter(rule => new RegExp(rule.condition.regexFilter).test(`https://${domain}/`))
      .sort((a, b) => b.priority - a.priority)[0]?.action.requestHeaders?.[0]?.value,
  };
}

const send = (h, type, fields, controller = h.controller, baseRevision = h.revision()) =>
  controller.handle({ type, ...fields, baseRevision, confirmed: true }, sender);
const save = (h, language) => send(h, 'saveProfile', {
  profile: { host, includeSubdomains: true, languageMode: 'manual', language },
});
const temporary = (h, language = 'ja') => send(h, 'setTemporarySiteException', {
  host, durationMinutes: 15, languageMode: 'manual', language,
});

test('a document opened at the deadline cannot pick up the expired zone while the alarm is delayed', async t => {
  const h = harness(t);
  h.advance(423);
  const browserZone = new Intl.DateTimeFormat().resolvedOptions().timeZone;
  const zone = browserZone === 'Asia/Tokyo' ? 'Europe/Berlin' : 'Asia/Tokyo';
  for (const durationMinutes of [15, 1440]) {
    await send(h, 'setTemporarySiteException', { host, durationMinutes, timezone: zone });
    const [script] = h.scripts.values();
    const { startedAt, expiresAt } = h.stored().temporarySiteExceptions[0];
    for (const family of ['chromium', 'firefox']) {
      const sources = await Promise.all(script.js.map(path =>
        readFile(new URL('../dist/' + family + '/' + path, import.meta.url), 'utf8')));
      const open = now => {
        const window = {};
        window.top = window;
        const context = vm.createContext({ window, location: { hostname: host, protocol: 'https:' }, Date: { now: () => now } });
        for (const source of sources) vm.runInContext(source, context);
        return vm.runInContext('Intl.DateTimeFormat().resolvedOptions().timeZone', context);
      };
      assert.equal(open(startedAt), zone);
      assert.equal(open(expiresAt - 1), zone);
      assert.equal(open(expiresAt), browserZone);
      assert.equal(open(expiresAt + 30_000), browserZone);
    }
  }
});

test('a temporary registration cannot persist into another session before the controller resumes', async t => {
  const h = harness(t);
  await send(h, 'setSiteTimezone', { host, mode: 'manual', timezone: 'Europe/Paris' });
  const script = () => [...h.scripts.values()][0];
  assert.equal(script().persistAcrossSessions, true);
  await send(h, 'setTemporarySiteException', { host, durationMinutes: 15, timezone: 'Asia/Tokyo' });
  assert.equal(script().persistAcrossSessions, false);
  h.scripts.clear();
  await h.make().recover();
  assert.equal(script().persistAcrossSessions, false);
  h.advance(900_000);
  await h.make().recover();
  assert.equal(script().persistAcrossSessions, true);
  assert.deepEqual(script().js, ['timezones/Europe--Paris.js']);
});

test('a temporary exact language survives restart and expires to the latest permanent value without covering children', async t => {
  const h = harness(t);
  await save(h, 'fr');
  await temporary(h);
  assert.equal(h.alarms.get('site-exception-expiry'), h.start + 900_000);
  assert.equal(h.language(host), 'ja');
  assert.equal(h.language(`child.${host}`), 'fr');
  await save(h, 'de');
  assert.equal(h.language(host), 'ja');
  assert.equal(h.language(`child.${host}`), 'de');
  const newController = h.make();
  await newController.recover();
  assert.equal(h.language(host), 'ja');
  h.advance(900_000);
  await newController.expireSiteExceptions();
  assert.equal(h.language(host), 'de');
  const { state } = await send(h, 'getState', {}, newController);
  assert.equal(state.temporarySiteExceptions, undefined);
  assert.equal(state.profiles[0].language, 'de');
  assert.equal(h.alarms.size, 0);
});

test('expiry is revisioned and cannot let a stale editor recreate a temporary exception', async t => {
  const h = harness(t);
  await temporary(h);
  const stale = h.revision();
  h.advance(900_000);
  await assert.rejects(send(h, 'setTemporarySiteException', {
    host, durationMinutes: 15, languageMode: 'manual', language: 'de',
  }, h.controller, stale), /conflict/);
  assert.equal(h.language(host), undefined);
});

test('expiry removes a temporary rule when permission is gone and leaves the saved rule for a future grant', async t => {
  const h = harness(t);
  await save(h, 'fr');
  await temporary(h);
  h.grant(false);
  h.advance(900_000);
  await h.make().recover();
  assert.equal(h.language(host), undefined);
  h.grant(true);
  const controller = h.make();
  await controller.permissionsChanged({ origins: [`*://*.${host}/*`] }, false);
  assert.equal(h.language(host), 'fr');
});

test('a temporary time zone leaves the named language in effect and restores the named zone when ended', async t => {
  const h = harness(t);
  const { id } = await send(h, 'saveNamedProfile', {
    profile: { name: 'Paris', languageMode: 'manual', language: 'fr', timezone: 'Europe/Paris' },
  });
  await send(h, 'assignNamedProfile', { id, hosts: [host] });
  h.permissions.length = 0;
  const result = await send(h, 'setTemporarySiteException', { host, durationMinutes: 60, timezone: 'Asia/Tokyo' });
  assert.equal(result.pending, false);
  assert.ok(h.permissions.length);
  assert.ok(h.permissions.every(scope => scope.origins?.every(origin => origin === `*://${host}/*`)));
  const activeReply = await send(h, 'getState', { hostname: host });
  const active = siteSummary(host, activeReply);
  assert.equal(h.language(host), 'fr');
  assert.equal(active.language.source, 'site');
  assert.equal(active.timezone.source, 'temporary');
  assert.equal(active.timezone.status, 'registered');
  assert.equal([...h.scripts.values()][0].js.at(-1), 'temporary/timezones/Asia--Tokyo.js');
  assert.equal(activeReply.state.profiles[0].namedProfileId, id);

  await send(h, 'endTemporarySiteException', { host });
  assert.equal(h.language(host), 'fr');
  assert.deepEqual([...h.scripts.values()][0].js, ['timezones/Europe--Paris.js']);
  const restored = await send(h, 'getState', { hostname: host });
  assert.equal(restored.state.profiles[0].namedProfileId, id);
  assert.equal(restored.state.temporarySiteExceptions, undefined);
  assert.equal(h.alarms.size, 0);
});

test('revoking the exact site grant removes both temporary registrations without dropping the saved exception', async t => {
  const h = harness(t);
  await save(h, 'fr');
  await send(h, 'setTemporarySiteException', {
    host, durationMinutes: 60, languageMode: 'manual', language: 'ja', timezone: 'Asia/Tokyo',
  });
  assert.equal(h.scripts.size, 1);
  h.grant(false);
  await h.controller.permissionsChanged({ origins: [`*://${host}/*`] }, true);
  assert.equal(h.scripts.size, 0);
  const stateWithoutGrant = await send(h, 'getState', {});
  assert.equal(stateWithoutGrant.state.profiles[0].language, 'fr');
  assert.equal(stateWithoutGrant.localTimezones.registeredHosts.length, 0);
  await send(h, 'endTemporarySiteException', { host });
  h.grant(true);
  await h.controller.permissionsChanged({ origins: [`*://${host}/*`] }, false);
  assert.equal(h.language(host), 'fr');
  assert.equal(h.scripts.size, 0);
});

test('browser time zone excludes only that host from the active Secondary setting, survives restart, and can inherit again', async t => {
  const h = harness(t, true);
  const coverage = () => [...h.scripts.values()].find(script => script.id.startsWith('nrr-regional-timezone-'));
  const controller = h.controller;
  await send(h, 'setRegionalProfile', { enabled: true, confirmTimezone: true });
  assert.ok(coverage(), 'a Secondary time zone really is registered');
  await send(h, 'saveProfile', { profile: {
    host, includeSubdomains: false, languageMode: 'inherit', timezoneMode: 'system',
  } });
  assert.deepEqual(coverage().excludeMatches, [`*://${host}/*`]);
  assert.equal([...h.scripts.values()].some(script => script.id.startsWith('nrr-timezone-')), false);
  assert.equal(h.language(host), 'fr');
  const restart = h.make();
  await restart.recover();
  assert.deepEqual(coverage().excludeMatches, [`*://${host}/*`]);
  const active = siteSummary(host, await send(h, 'getState', { hostname: host }, restart));
  assert.equal(active.timezone.source, 'site');
  assert.equal(active.timezone.value, null);
  const child = siteSummary(`sub.${host}`, await send(h, 'getState', {}, restart));
  assert.equal(child.timezone.value, 'Europe/Paris');
  await send(h, 'setSiteTimezone', { host, mode: 'inherit' }, restart);
  assert.deepEqual(coverage().excludeMatches, []);
  const inherited = siteSummary(host, await send(h, 'getState', { hostname: host }, restart));
  assert.equal(inherited.timezone.value, 'Europe/Paris');
  assert.equal((await send(h, 'getState', {}, controller)).state.profiles.length, 0);
});

test('temporary browser time zone takes no exact-site grant and restores the prior manual registration at expiry', async t => {
  const h = harness(t, true);
  await send(h, 'setRegionalProfile', { enabled: true, confirmTimezone: true });
  const local = () => [...h.scripts.values()].find(script => script.id.startsWith('nrr-timezone-'));
  await send(h, 'setSiteTimezone', { host, mode: 'manual', timezone: 'Asia/Tokyo' });
  assert.deepEqual(local().js, ['timezones/Asia--Tokyo.js']);
  h.permissions.length = 0;
  await send(h, 'setTemporarySiteException', { host, durationMinutes: 15, timezoneMode: 'system' });
  assert.equal(local(), undefined);
  assert.ok(h.permissions.every(scope => !scope.origins?.includes(`*://${host}/*`)));
  const during = siteSummary(host, await send(h, 'getState', { hostname: host }));
  assert.equal(during.timezone.source, 'temporary');
  assert.equal(during.timezone.value, null);
  h.advance(900_000);
  await h.controller.expireSiteExceptions();
  assert.deepEqual(local().js, ['timezones/Asia--Tokyo.js']);
});

test('an idle browser must retire the old refresh alarm so the worker can acquire new native rights', async t => {
  const h = harness(t, true);
  h.alarms.set('regional-profile', 0.5);
  await h.controller.recover();
  assert.equal(h.alarms.has('regional-profile'), false);
  await send(h, 'setRegionalProfile', { enabled: true, confirmTimezone: true });
  assert.equal(h.alarms.get('regional-profile'), 0.5);
  await temporary(h);
  await send(h, 'setRegionalProfile', { enabled: false });
  assert.equal(h.alarms.get('regional-profile'), 0.5);
  h.advance(900_000);
  await h.controller.expireSiteExceptions();
  assert.equal(h.alarms.size, 0);
});

test('revoked or unusable native access must let the worker sleep without forgetting the regional choice', async t => {
  const h = harness(t, true);
  const native = { permissions: ['nativeMessaging'] };
  await send(h, 'setRegionalProfile', { enabled: true, confirmTimezone: true });
  const saved = h.stored();
  h.grant(false);
  await h.controller.permissionsChanged(native, true);
  assert.equal(h.alarms.has('regional-profile'), false);
  h.grant(true);
  h.connection.failureReason = () => 'api-unavailable';
  await h.controller.permissionsChanged(native, false);
  assert.equal(h.alarms.has('regional-profile'), false);
  const restarted = h.make();
  h.connection.failureReason = () => null;
  await restarted.recover();
  assert.equal(h.alarms.get('regional-profile'), 0.5);
  assert.deepEqual(h.stored(), saved);
});

test('a temporary override leaves room for a new native worker without missing its deadline', async t => {
  const h = harness(t, true);
  await save(h, 'fr');
  await temporary(h);
  const deadline = h.alarms.get('site-exception-expiry');
  h.connection.failureReason = () => 'api-unavailable';
  await h.controller.permissionsChanged({ permissions: ['nativeMessaging'] }, false);
  assert.equal(h.alarms.get('regional-profile'), 1);
  assert.equal(h.alarms.get('site-exception-expiry'), deadline);
  assert.equal(h.language(host), 'ja');
  h.advance(60_000);
  h.connection.failureReason = () => null;
  const restarted = h.make();
  await restarted.recover();
  assert.equal(h.alarms.get('regional-profile'), 0.5);
  assert.equal(h.alarms.get('site-exception-expiry'), deadline);
  assert.equal(h.language(host), 'ja');
  h.advance(840_000);
  await restarted.expireSiteExceptions();
  assert.equal(h.language(host), 'fr');
  assert.equal(h.alarms.size, 0);
});

test('a failed permission lookup keeps a retry scheduled without authorizing regional rules', async t => {
  const h = harness(t, true);
  await send(h, 'setRegionalProfile', { enabled: true, confirmTimezone: true });
  h.grant(new Error('permission service unavailable'));
  await h.make().recover();
  assert.equal(h.alarms.get('regional-profile'), 0.5);
  assert.equal(h.language(host), undefined);
  h.grant(true);
  await h.make().recover();
  assert.ok(h.language(host));
});

test('offline expiry needs a fallback wake even after browser restart without a regional profile', async t => {
  const h = harness(t);
  await temporary(h);
  assert.equal(h.alarms.get('regional-profile'), 0.5);
  h.alarms.clear();
  const restarted = h.make();
  await restarted.recover();
  assert.equal(h.alarms.get('regional-profile'), 0.5);
  await send(h, 'endTemporarySiteException', { host }, restarted);
  assert.equal(h.alarms.size, 0);
});

test('a failed one-shot alarm still expires while NRR is disconnected and the editor is closed', async t => {
  const h = harness(t);
  await save(h, 'fr');
  h.failAlarms();
  const result = await temporary(h);
  assert.equal(result.pending, true);
  assert.equal(h.language(host), 'ja');
  assert.equal(h.alarms.size, 0);
  h.advance(900_000);
  await h.controller.refreshRegionalConnection();
  assert.equal(h.language(host), 'fr');
});

test('expiry restores browser registrations despite failed writes and commits the same cleanup after restart', async t => {
  const h = harness(t, true);
  const other = 'other.example.org';
  const surviving = 'surviving.example.org';
  const registration = name => [...h.scripts.values()].find(script =>
    script.id.startsWith('nrr-timezone-') && script.matches.includes(`*://${name}/*`));
  const exclusions = () => [...h.scripts.values()].find(script =>
    script.id.startsWith('nrr-regional-timezone-')).excludeMatches;
  await send(h, 'setRegionalProfile', { enabled: true, confirmTimezone: true });
  await send(h, 'saveProfile', { profile: {
    host, includeSubdomains: false, languageMode: 'manual', language: 'de', timezone: 'Asia/Tokyo',
  } });
  await send(h, 'setTemporarySiteException', { host, durationMinutes: 15,
    languageMode: 'manual', language: 'ja', timezoneMode: 'system' });
  await send(h, 'setTemporarySiteException', { host: other, durationMinutes: 15, timezone: 'America/Toronto' });
  await send(h, 'setTemporarySiteException', { host: surviving, durationMinutes: 60,
    languageMode: 'manual', language: 'it', timezone: 'Asia/Tokyo' });
  assert.equal(h.language(host), 'ja');
  assert.equal(registration(host), undefined);
  assert.ok(registration(other));
  const saved = h.stored();
  h.failWrites(true);
  h.advance(900_000);
  const restarted = h.make();
  await restarted.recover();
  assert.equal(h.language(host), 'de');
  assert.deepEqual(registration(host).js, ['timezones/Asia--Tokyo.js']);
  assert.equal(registration(other), undefined);
  assert.ok(!exclusions().includes(`*://${other}/*`));
  assert.equal(h.language(surviving), 'it');
  assert.ok(registration(surviving));
  assert.deepEqual(h.stored(), saved);
  const pending = await send(h, 'getState', { hostname: host }, restarted);
  assert.equal(pending.temporarySyncPending, true);
  assert.equal(pending.state.revision, saved.revision);
  assert.equal(siteSummary(host, pending).language.value, 'de');
  h.failWrites(false);
  await assert.rejects(send(h, 'setTemporarySiteException', {
    host, durationMinutes: 15, languageMode: 'manual', language: 'ja',
  }, restarted, saved.revision), /conflict/);
  const committed = h.stored();
  assert.equal(committed.revision, saved.revision + 1);
  assert.deepEqual(committed.profiles, saved.profiles);
  assert.deepEqual(committed.temporarySiteExceptions, saved.temporarySiteExceptions.filter(site => site.host === surviving));
  assert.deepEqual(committed.pendingTimezones, []);
});

test('a failed explicit write neither adds nor ends a temporary browser rule', async t => {
  const h = harness(t);
  await save(h, 'fr');
  h.failWrites(true);
  await assert.rejects(temporary(h), /storage_failed/);
  assert.equal(h.language(host), 'fr');
  assert.equal(h.stored().temporarySiteExceptions, undefined);
  h.failWrites(false);
  await temporary(h);
  const saved = h.stored();
  h.failWrites(true);
  await assert.rejects(send(h, 'endTemporarySiteException', { host }), /storage_failed/);
  assert.equal(h.language(host), 'ja');
  assert.deepEqual(h.stored(), saved);
});
