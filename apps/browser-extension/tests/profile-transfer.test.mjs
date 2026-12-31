import assert from 'node:assert/strict';
import test from 'node:test';
import { access } from 'node:fs/promises';
import { createController, emptyState } from '../src/controller.js';
import { exportSiteExceptions, parseSiteExceptions, previewSiteExceptions } from '../src/profile-transfer.js';

const existing = { host: 'shop.example.test', includeSubdomains: true, languageMode: 'manual', language: 'ja' };
const incoming = { ...existing, includeSubdomains: false, language: 'es' };
const added = { host: 'new.example.test', includeSubdomains: false, languageMode: 'system' };
const file = profiles => JSON.stringify({ format: 'nrr-site-exceptions', version: 1, profiles });

test('importing even identical values over a paused exception requires explicit replacement', () => {
  const [row] = previewSiteExceptions([existing], [], [existing]);
  assert.equal(row.status, 'conflict');
  assert.equal(row.paused, true);
  assert.equal(row.before.host, existing.host);
});

test('version 2 preserves a browser time zone without a synthetic IANA value, and still reads version 1', () => {
  const saved = { host: 'browser-zone.example.test', includeSubdomains: false, languageMode: 'inherit', timezoneMode: 'system' };
  const encoded = exportSiteExceptions([saved, existing]);
  assert.equal(JSON.parse(encoded).version, 2);
  assert.deepEqual(parseSiteExceptions(encoded), [saved, existing]);
  assert.deepEqual(parseSiteExceptions(file([existing])), [existing]);
  assert.throws(() => parseSiteExceptions(file([saved])), /import_invalid/);
  for (const invalid of [{ ...saved, timezone: 'Asia/Tokyo' }, { ...saved, extendedTimezone: true }]) {
    const text = JSON.stringify({ ...JSON.parse(encoded), profiles: [invalid] });
    assert.throws(() => parseSiteExceptions(text), /import_invalid/);
  }
});

test('both browser packages include the import modules used by the background and settings', async () => {
  for (const browser of ['chromium', 'firefox']) {
    for (const name of ['profile-transfer.js', 'profile-values.js', 'ui/profile-transfer.js']) {
      await access(new URL(`../dist/${browser}/${name}`, import.meta.url));
    }
  }
});

function harness(overrides = {}) {
  const before = { ...emptyState(), profiles: [existing], regionalEnabled: true, regionalHostConsent: true,
    webRtc: { owned: true, enabled: true } };
  let state = structuredClone(before);
  let rules = [];
  let denied = false;
  let diskFull = false;
  let dnrFailure = false;
  const writes = [];
  const api = {
    runtime: { id: 'test', getURL: path => 'chrome-extension://test/' + path },
    storage: { local: {
      get: async () => ({ profilesV1: structuredClone(state) }),
      set: async ({ profilesV1 }) => {
        if (diskFull) throw new Error('disk full');
        state = structuredClone(profilesV1);
        writes.push(state);
      },
    } },
    permissions: { contains: async () => !denied },
    declarativeNetRequest: {
      getDynamicRules: async () => rules,
      getSessionRules: async () => [],
      updateSessionRules: async () => {},
      updateDynamicRules: async ({ addRules }) => {
        if (dnrFailure) throw new Error('DN rules unavailable');
        rules = addRules;
      },
    },
    ...overrides,
  };
  const controller = createController(api, (site, global) => site || global, { webRtc: false });
  const sender = { id: 'test', url: api.runtime.getURL('ui/options.html') };
  const send = message => controller.handle(message, sender);
  const preview = (profiles = [incoming, added]) => send({ type: 'previewSiteImport', text: file(profiles) });
  const apply = (hosts, baseRevision = 0, confirmed = true) => send({
    type: 'applySiteImport', text: file([incoming, added]), hosts, baseRevision, confirmed,
  });
  return { before, writes, send, preview, apply, controller, api, current: () => state, rules: () => rules,
    deny: () => { denied = true; }, fillDisk: () => { diskFull = true; },
    failRules: value => { dnrFailure = value; } };
}

test('export and preview are read-only and exclude browser permissions and application state', async () => {
  const h = harness();
  const exported = await h.send({ type: 'exportSiteExceptions' });
  assert.deepEqual(JSON.parse(exported.text), JSON.parse(file([existing])));
  const preview = await h.preview();
  assert.deepEqual(preview.rows.map(row => row.status), ['conflict', 'new']);
  assert.deepEqual(preview.rows[0].before, existing);
  assert.deepEqual(preview.rows[0].after, incoming);
  assert.equal(preview.baseRevision, 0);
  assert.deepEqual(h.writes, []);
});

test('the commit merges only selected rows and rejects a stale or unconfirmed preview', async () => {
  const h = harness();
  await assert.rejects(h.apply([incoming.host], 0, false), /consent_required/);
  await h.apply([added.host]);
  assert.deepEqual(h.current().profiles.map(profile => profile.host), [existing.host, added.host]);
  assert.deepEqual(h.current().profiles[0], existing);
  assert.deepEqual(h.current().webRtc, h.before.webRtc);
  assert.equal(h.current().regionalEnabled, true);
  await assert.rejects(h.apply([incoming.host]), /conflict/);
  await h.apply([incoming.host], 1);
  assert.deepEqual(h.current().profiles[0], incoming);
  assert.equal(h.current().profiles.length, 2);
  assert.equal(h.current().revision, 2);
});

test('a permission refusal or storage failure leaves all exceptions alone', async () => {
  const denied = harness();
  denied.deny();
  await assert.rejects(denied.apply([incoming.host, added.host]), /permission_required/);
  assert.deepEqual(denied.current(), denied.before);
  assert.equal(denied.rules().length, 0);
  const full = harness();
  full.fillDisk();
  await assert.rejects(full.apply([incoming.host, added.host]), /storage_failed/);
  assert.deepEqual(full.current(), full.before);
  assert.equal(full.rules().length, 0);
});

test('a browser failure preserves the whole committed merge and recovery applies it later', async () => {
  const h = harness();
  h.failRules(true);
  assert.equal((await h.apply([incoming.host, added.host])).pending, true);
  assert.equal(h.current().pendingLanguage, true);
  assert.deepEqual(h.current().profiles.map(profile => profile.host), [existing.host, added.host]);
  h.failRules(false);
  await h.controller.recover();
  assert.equal(h.current().pendingLanguage, false);
  assert.equal(h.current().revision, 1);
});

test('malformed, unsupported and duplicate-normalized records do not change state', async () => {
  const h = harness();
  for (const text of [
    '{', file([existing, { ...existing, host: 'SHOP.EXAMPLE.TEST.' }]), file([{ ...existing, privacy: true }]),
    file([{ ...existing, host: 'example.test/path' }]), file([{ ...existing, language: 'bad tag' }]),
    file([{ ...existing, languageMode: 'inherit' }]),
    JSON.stringify({ ...JSON.parse(file([existing])), version: 3 }),
    '['.repeat(200) + ']'.repeat(200), ' '.repeat(65537),
  ]) {
    await assert.rejects(h.send({ type: 'previewSiteImport', text }), /import_(invalid|version|size)/, text.slice(0, 100));
  }
  assert.deepEqual(h.writes, []);
});

test('a zone requiring an unavailable browser capability is reported and cannot be selected', async () => {
  const h = harness();
  const zone = { ...incoming, timezone: 'Asia/Tokyo' };
  const { rows } = await h.preview([zone]);
  assert.equal(rows[0].status, 'conflict');
  assert.equal(rows[0].blocked, 'timezone');
  await assert.rejects(h.send({ type: 'applySiteImport', text: file([zone]), hosts: [zone.host],
    baseRevision: 0, confirmed: true }), /import_unavailable/);
  assert.deepEqual(h.writes, []);
});
