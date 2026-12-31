import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const host = 'shop.example.org';
const parent = { host: 'example.org', includeSubdomains: true, languageMode: 'manual', language: 'ja', timezone: 'Asia/Tokyo' };
const zone = { host, includeSubdomains: false, languageMode: 'inherit', timezone: 'Europe/Paris' };
const policy = {
  language: { state: 'configured', value: 'fr-CA' },
  timezone: { state: 'configured', value: 'America/Toronto' },
  siteRules: { omitted: 64, primary: [], secondary: [] },
};
async function summarize(profiles, changes = {}) {
  const { siteSummary } = await import('../src/ui/site-summary.js');
  return siteSummary(host, {
    state: { global: { languageMode: 'manual', language: 'de' }, profiles, regionalEnabled: true },
    integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
    nrrSecondaryPolicy: policy, regionalStatus: 'language_timezone',
    localTimezones: { available: true, registeredHosts: [host] },
    ...changes,
  });
}

test('a configured time zone must not be described as permanently unavailable in the popup', async () => {
  const html = await readFile(new URL('../src/ui/popup.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /data-i18n="timezone_unavailable"/);
  assert.doesNotMatch(html, /data-i18n="route_unavailable"/);
});

test('a timezone-only exception inherits the parent language but a child never inherits its timezone', async () => {
  const summary = await summarize([parent, zone]);
  assert.equal(summary.language.value, 'ja');
  assert.equal(summary.language.sourceHost, parent.host);
  assert.equal(summary.timezone.value, zone.timezone);
  assert.equal(summary.timezone.sourceHost, host);
  assert.equal((await summarize([parent])).timezone.value, null);
});

test('a negotiated service with mixed rules does not assign this site to Secondary', async () => {
  const summary = await summarize([]);
  assert.equal(summary.role, 'unknown');
  assert.notEqual(summary.language.value, 'fr-CA');
  assert.notEqual(summary.timezone.value, 'America/Toronto');
});

test('only an unresolved name affected by the active compatibility path needs update guidance', async () => {
  const known = { ...policy.siteRules, revision: 'rules-7',
    secondary: [{ kind: 'exact', host }] };
  const settings = { global: { languageMode: 'system' }, profiles: [],
    regionalEnabled: true, regionalHostConsent: true };
  const live = { state: settings, nrrPolicyReadStatus: 'partial',
    nrrSecondaryPolicy: { ...policy, siteRules: known } };
  const hint = async changes => (await summarize([], { ...live, ...changes })).needsRegionalNameCheck;
  assert.equal(await hint(), true);
  for (const changes of [
    { siteDecision: 'primary' }, { siteDecision: 'secondary' }, { integration: 'unavailable' },
    { nrrServiceStatus: 'unknown' }, { nrrPolicyReadStatus: 'unavailable' },
    { nrrPolicyReadStatus: 'unsupported' }, { nrrSecondaryPolicy: null },
    { state: { ...settings, regionalEnabled: false } },
    { state: { ...settings, regionalHostConsent: false } },
    { state: { ...settings, profiles: [{ ...zone, languageMode: 'manual', language: 'ja' }] } },
  ]) assert.equal(await hint(changes), false);
  for (const siteRules of [
    { ...known, omitted: 0 }, { ...known, revision: undefined }, { ...known, explicitDomains: true },
    { ...known, secondaryDecisions: ['secondary'] }, { ...known, secondary: [] },
    { ...known, primary: [{ kind: 'exact', host }] },
  ]) assert.equal(await hint({ nrrSecondaryPolicy: { ...policy, siteRules } }), false);
  assert.equal(await hint({ state: { ...settings, profiles: [zone] } }), true,
    'a local time zone still leaves the inherited language dependent on the site check');
  assert.equal(await hint({ state: { ...settings, global: { languageMode: 'route' }, profiles: [zone] } }), false,
    'a browser-wide route language already has the configured value');
});

test('a language-only regional rule does not claim that the configured zone is registered', async () => {
  const summary = await summarize([], { siteDecision: 'secondary', regionalStatus: 'language_only' });
  assert.equal(summary.role, 'secondary');
  assert.equal(summary.language.value, 'fr-CA');
  assert.equal(summary.timezone.value, 'America/Toronto');
  assert.equal(summary.timezone.status, 'pending');
});

test('a disconnected host cannot confirm an old assignment or supply a stale route language', async () => {
  const summary = await summarize([{ host, languageMode: 'route' }], {
    integration: 'unavailable', siteDecision: 'secondary',
  });
  assert.equal(summary.role, 'unknown');
  assert.equal(summary.language.value, 'de');
  assert.equal(summary.timezone.value, null);
});

test('the explicit route language never implies a network assignment or a regional timezone', async () => {
  const summary = await summarize([{ host, languageMode: 'route' }]);
  assert.equal(summary.language.value, 'fr-CA');
  assert.equal(summary.role, 'unknown');
  assert.equal(summary.timezone.value, null);
});

test('an explicit browser language wins over its parent and an offline route falls back to it', async () => {
  const browser = await summarize([parent, { host, languageMode: 'system' }]);
  assert.equal(browser.language.value, null);
  assert.equal(browser.language.sourceHost, host);
  const offline = await summarize([parent, { host, languageMode: 'route' }], {
    integration: 'unavailable', nrrServiceStatus: 'unknown', nrrSecondaryPolicy: null,
  });
  assert.equal(offline.language.value, 'ja');
  assert.equal(offline.language.sourceHost, parent.host);
});

test('a missing registration and unavailable user scripts are distinct from a registered exception', async () => {
  const unsupported = await summarize([zone], { localTimezones: { available: false, registeredHosts: [] } });
  const missing = await summarize([zone], { localTimezones: { available: true, registeredHosts: [] } });
  assert.equal(unsupported.timezone.status, 'unavailable');
  assert.equal(missing.timezone.status, 'pending');
  assert.equal((await summarize([zone])).timezone.status, 'registered');
});
