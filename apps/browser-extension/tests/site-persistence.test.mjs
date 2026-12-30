import assert from 'node:assert/strict';
import test from 'node:test';
import { createController } from '../src/controller.js';
import { siteTimezone } from '../src/site-timezone.js';

const host = 'shop.example.test';
const language = { host, includeSubdomains: true, languageMode: 'manual', language: 'ja' };
const sender = { id: 'test-extension', url: 'chrome-extension://test-extension/ui/options.html' };

function setup(connection = null) {
  let stored = {};
  const registrations = new Map();
  let rules = [];
  let session = [];
  let scriptsAvailable = true;
  let registrationFails = false;
  let languageWriteFails = false;
  const revokedOrigins = new Set();
  const api = {
    runtime: { id: sender.id, getManifest: () => ({ permissions: ['scripting'] }),
      getURL: path => path.startsWith('ui/') ? `chrome-extension://test-extension/${path}` : `data:text/plain,${path}` },
    permissions: { contains: async ({ origins }) => !origins?.some(origin => revokedOrigins.has(origin)) },
    storage: { local: {
      get: async () => structuredClone(stored),
      set: async value => { stored = structuredClone(value); },
    } },
    scripting: {
      getRegisteredContentScripts: async () => {
        if (!scriptsAvailable) throw new Error('scripts unavailable');
        return [...registrations.values()];
      },
      registerContentScripts: async entries => {
        if (registrationFails) throw new Error('script registration interrupted');
        for (const entry of entries) registrations.set(entry.id, entry);
      },
      updateContentScripts: async entries => {
        for (const entry of entries) registrations.set(entry.id, entry);
      },
      unregisterContentScripts: async ({ ids }) => {
        for (const id of ids) registrations.delete(id);
      },
    },
    declarativeNetRequest: {
      getDynamicRules: async () => rules,
      updateDynamicRules: async ({ addRules }) => {
        if (languageWriteFails) throw new Error('language update interrupted');
        rules = addRules;
      },
      getSessionRules: async () => session,
      updateSessionRules: async ({ addRules }) => { session = addRules; },
    },
  };
  const makeController = () => createController(api, (site, global) => site || global, { webRtc: true }, connection);
  const controller = makeController();
  const snapshot = () => structuredClone(stored.profilesV1);
  const command = (type, options = {}) => controller.handle({
    type, confirmed: true, baseRevision: snapshot()?.revision ?? 0, ...options,
  }, sender);
  return {
    api, command, controller, makeController, snapshot, registrations, rules: () => rules,
    sessionRules: () => session,
    registered: site => [...registrations.values()].find(entry => entry.matches.includes(`*://${site}/*`)),
    setScriptsAvailable: value => { scriptsAvailable = value; },
    setRegistrationFails: value => { registrationFails = value; },
    setLanguageWriteFails: value => { languageWriteFails = value; },
    loseHostAccess: site => { revokedOrigins.add(`*://${site}/*`); },
  };
}

test('time zone capability follows script access without claiming control of routing', async () => {
  const h = setup();
  const capabilities = async () => (await h.command('getState')).capabilities;
  assert.equal((await capabilities()).timezone, true);
  assert.equal((await capabilities()).route, false);
  h.setScriptsAvailable(false);
  assert.equal((await capabilities()).timezone, false);
  h.setScriptsAvailable(true);
  assert.equal((await capabilities()).timezone, true);
});

test('saving a manual timezone creates an exact host row and a revision while language stays inherited', async () => {
  const h = setup();
  await h.command('setSiteTimezone', { host, mode: 'manual', timezone: 'Asia/Tokyo' });

  assert.deepEqual(h.snapshot()?.profiles, [{
    host, includeSubdomains: false, languageMode: 'inherit', language: 'en', timezone: 'Asia/Tokyo',
  }]);
  assert.equal(h.snapshot().revision, 1);
  assert.deepEqual(h.registered(host)?.matches, [`*://${host}/*`]);
  assert.deepEqual(h.rules(), []);
  await assert.rejects(h.command('setSiteTimezone', { host, mode: 'inherit', baseRevision: 0 }), /conflict/);
});

test('language edits and language-only deletion preserve the exact timezone until timezone inheritance', async () => {
  const h = setup();
  await h.command('setSiteTimezone', { host, mode: 'manual', timezone: 'Asia/Tokyo' });
  await h.command('saveProfile', { profile: language });
  assert.equal(h.snapshot().profiles[0].timezone, 'Asia/Tokyo');
  assert.equal(h.snapshot().profiles[0].includeSubdomains, true);
  assert.equal(h.rules()[0].action.requestHeaders[0].value, 'ja');
  await h.command('deleteProfile', { host });
  assert.equal(h.snapshot().profiles[0].languageMode, 'inherit');
  assert.equal(h.snapshot().profiles[0].includeSubdomains, false);
  assert.equal(h.snapshot().profiles[0].timezone, 'Asia/Tokyo');
  assert.ok(h.registered(host));
  assert.deepEqual(h.rules(), []);
  await h.command('setSiteTimezone', { host, mode: 'inherit' });
  assert.deepEqual(h.snapshot().profiles, []);
  assert.equal(h.registered(host), undefined);
});

test('one save can edit both settings and one delete restores both settings', async () => {
  const h = setup();
  await h.command('saveProfile', { profile: { ...language, timezone: 'America/Toronto' } });
  assert.equal(h.snapshot().profiles[0].timezone, 'America/Toronto');
  assert.ok(h.registered(host));
  assert.equal(h.rules()[0].action.requestHeaders[0].value, 'ja');
  await h.command('saveProfile', { profile: { ...language, timezone: null } });
  assert.equal(h.snapshot().profiles[0].timezone, undefined);
  assert.equal(h.registered(host), undefined);
  assert.equal(h.rules()[0].action.requestHeaders[0].value, 'ja');
  await h.command('saveProfile', { profile: { ...language, timezone: 'America/Toronto' } });
  await h.command('deleteSiteOverrides', { host });
  assert.deepEqual(h.snapshot().profiles, []);
  assert.equal(h.registered(host), undefined);
  assert.deepEqual(h.rules(), []);
});

test('startup restores only saved timezones with host access and preserves legacy registrations', async () => {
  const h = setup();
  const deniedHost = 'denied.example.test';
  const legacyHost = 'legacy.example.test';
  await h.command('setSiteTimezone', { host, mode: 'manual', timezone: 'Asia/Tokyo' });
  await h.command('setSiteTimezone', { host: deniedHost, mode: 'manual', timezone: 'America/Toronto' });
  h.registrations.clear();
  await siteTimezone(h.api, legacyHost, 'Europe/Paris');
  h.loseHostAccess(deniedHost);

  await h.makeController().recover();
  assert.deepEqual(h.registered(host)?.js, ['timezones/Asia--Tokyo.js'], 'the saved host should be registered again');
  assert.equal(h.registered(host)?.allFrames, false, 'restoring the saved host cannot widen its scope');
  assert.equal(h.registered(deniedHost), undefined);
  assert.ok(h.registered(legacyHost), 'unmigrated registration is outside reconciliation');
});

test('an accepted timezone registration interrupted after persistence is retried at startup', async () => {
  const h = setup();
  h.setRegistrationFails(true);
  await assert.rejects(h.command('setSiteTimezone', { host, mode: 'manual', timezone: 'Asia/Tokyo' }));
  assert.equal(h.snapshot()?.profiles[0].timezone, 'Asia/Tokyo');
  assert.equal(h.snapshot().pending, true);
  h.setRegistrationFails(false);
  await h.makeController().recover();
  assert.ok(h.registered(host));
  assert.equal(h.snapshot().pending, false);
});

test('deleting both settings still clears language when packaged registrations cannot be read', async () => {
  const h = setup();
  await h.command('saveProfile', { profile: language });
  await h.command('setSiteTimezone', { host, mode: 'manual', timezone: 'Asia/Tokyo' });
  h.setScriptsAvailable(false);
  await assert.rejects(h.command('deleteSiteOverrides', { host }));
  assert.deepEqual(h.snapshot().profiles, []);
  assert.deepEqual(h.rules(), []);
  assert.equal(h.snapshot().pending, true);
  h.setScriptsAvailable(true);
  await h.makeController().recover();
  assert.equal(h.registered(host), undefined);
  assert.equal(h.snapshot().pending, false);
});

test('deleting both settings still clears timezone when the language update fails', async () => {
  const h = setup();
  await h.command('saveProfile', { profile: language });
  await h.command('setSiteTimezone', { host, mode: 'manual', timezone: 'Asia/Tokyo' });
  h.setLanguageWriteFails(true);
  await assert.rejects(h.command('deleteSiteOverrides', { host }));
  assert.deepEqual(h.snapshot().profiles, []);
  assert.equal(h.registered(host), undefined);
  assert.equal(h.snapshot().pending, true);
  h.setLanguageWriteFails(false);
  await h.makeController().recover();
  assert.deepEqual(h.rules(), []);
  assert.equal(h.snapshot().pending, false);
});

test('getState for a mixed host reads fresh site decisions without querying the service', async () => {
  const unknown = 'unknown.example.test';
  const siteRules = { revision: 'rules-1', omitted: 1, primary: [], secondary: [] };
  let overview = { language: { state: 'configured', value: 'fr-CA' }, siteRules };
  const queries = [];
  const connection = {
    status: () => 'host-responded-unverified',
    secondaryPolicy: () => overview,
    sitePolicy: async hostname => {
      queries.push(hostname);
      return { language: overview.language, siteDecision: hostname === host ? 'primary' : 'unknown' };
    },
  };
  const h = setup(connection);
  h.controller.trackSite(1, `https://${host}/`, false);
  await h.command('setRegionalProfile', { enabled: true });
  await h.controller.refreshSites();

  assert.deepEqual(queries, [host]);
  const decision = async hostname => (await h.command('getState', { hostname })).siteDecision;
  assert.equal(await decision(host), 'primary');
  assert.equal(await decision(unknown), 'unknown');
  overview = { ...overview, siteRules: { ...siteRules, revision: 'rules-2' } };
  assert.equal(await decision(host), 'unknown');
  assert.deepEqual(queries, [host], 'status reads must not request policy for a hostname');
});
test('one older tab cannot keep a revisited duplicate host outside the last 16 mixed decisions', async () => {
  const overview = {
    language: { state: 'configured', value: 'fr-CA' },
    siteRules: { revision: 'rules-1', omitted: 1, primary: [], secondary: [] },
  };
  const queried = [];
  const h = setup({
    status: () => 'host-responded-unverified',
    secondaryPolicy: () => overview,
    sitePolicy: async hostname => {
      queried.push(hostname);
      return { language: overview.language, siteDecision: hostname === host ? 'secondary' : 'primary' };
    },
  });
  const olderTab = 1;
  const reopenedTab = 2;
  h.controller.trackSite(olderTab, `https://${host}/`, false);
  h.controller.trackSite(reopenedTab, `https://${host}/other`, false);
  for (let i = 0; i < 16; ++i) h.controller.trackSite(10 + i, `https://tab${i}.test/`, false);
  await h.command('setRegionalProfile', { enabled: true });
  await h.controller.refreshSites();
  assert.equal(queried.length, 16);
  const role = async hostname => (await h.command('getState', { hostname })).siteDecision;
  assert.equal(await role(host), 'unknown');
  await h.controller.trackSite(reopenedTab, `https://${host}/new`);
  assert.equal(await role(host), 'secondary');
  assert.equal(await role('tab0.test'), 'unknown');
  assert.equal(queried.filter(name => name === host).length, 1);
  assert.ok(h.sessionRules().some(rule => new RegExp(rule.condition.regexFilter).test(`https://${host}/`)));
});

test('equivalent mixed overview keeps session rules and a fresh site decision', async () => {
  let overview = {
    language: { state: 'configured', value: 'fr-CA' },
    siteRules: { revision: 'rules-1', omitted: 1, primary: [], secondary: [] },
  };
  const connection = {
    status: () => 'host-responded-unverified',
    secondaryPolicy: () => overview,
    sitePolicy: async () => ({ language: overview.language, siteDecision: 'secondary' }),
  };
  const h = setup(connection);
  h.controller.trackSite(1, `https://${host}/`, false);
  await h.command('setRegionalProfile', { enabled: true });
  await h.controller.refreshSites();
  const before = h.sessionRules();
  assert.ok(before.length > 0);

  overview = structuredClone(overview);
  await h.controller.syncRegionalProfile();
  assert.deepEqual(h.sessionRules(), before, 'identical policy should not interrupt the session rules');
  assert.equal((await h.command('getState', { hostname: host })).siteDecision, 'secondary');
});

test('changing the IP generation invalidates a late mixed response and applies the new role', async () => {
  const snapshot = generation => ({ state: 'current', ip: '192.0.2.19', generation });
  let overview = {
    language: { state: 'configured', value: 'fr-CA' },
    siteRules: { revision: 'rules-1', omitted: 1, primary: [], secondary: [] },
    regionalSnapshot: snapshot('generation-1'),
  };
  let delay;
  const connection = {
    status: () => 'host-responded-unverified',
    secondaryPolicy: () => overview,
    sitePolicy: async () => {
      if (delay) return delay();
      return { language: overview.language, regionalSnapshot: overview.regionalSnapshot,
        siteDecision: overview.regionalSnapshot.generation === 'generation-3' ? 'primary' : 'secondary' };
    },
  };
  const h = setup(connection);
  h.controller.trackSite(1, `https://${host}/`, false);
  await h.command('setRegionalProfile', { enabled: true });
  await h.controller.refreshSites();
  assert.ok(h.sessionRules().length > 0);

  overview = { ...overview, regionalSnapshot: snapshot('generation-2') };
  let finish;
  const started = new Promise(resolve => {
    delay = () => new Promise(complete => { finish = complete; resolve(); });
  });
  const inFlight = h.controller.refreshSites();
  await started;
  overview = { ...overview, regionalSnapshot: snapshot('generation-3') };
  finish({ language: overview.language, regionalSnapshot: snapshot('generation-2'), siteDecision: 'secondary' });
  await inFlight;
  assert.equal((await h.command('getState', { hostname: host })).siteDecision, 'unknown');
  assert.deepEqual(h.sessionRules(), []);

  delay = null;
  await h.controller.refreshSites();
  assert.equal((await h.command('getState', { hostname: host })).siteDecision, 'primary');
  assert.deepEqual(h.sessionRules(), []);
});
