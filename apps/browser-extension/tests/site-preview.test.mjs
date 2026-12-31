import assert from 'node:assert/strict';
import test from 'node:test';
import { previewHostname, previewSite } from '../src/ui/site-summary.js';

const site = 'store.example.test';
const state = {
  regionalEnabled: true,
  profiles: [
    { host: site, languageMode: 'manual', language: 'ja', timezone: 'Asia/Tokyo' },
    { host: 'example.test', includeSubdomains: true, languageMode: 'manual', language: 'es' },
  ],
  global: { languageMode: 'system' },
};
const reply = {
  state, integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
  regionalStatus: 'language_timezone', localTimezones: { available: true, registeredHosts: [] },
  nrrSecondaryPolicy: {
    language: { state: 'configured', value: 'fr-CA' }, timezone: { state: 'configured', value: 'America/Toronto' },
    siteRules: { defaultRoute: 'secondary', omitted: 0, primary: [], secondary: [] },
  },
};

test('an address check normalizes a web URL to a host and rejects credentials and unsupported schemes', () => {
  assert.equal(previewHostname('https://Store.Example.Test:8443/path?q=1#test'), site);
  assert.equal(previewHostname(' store.example.test. '), site);
  assert.equal(previewHostname('BÜCHER.example'), 'xn--bcher-kva.example');
  for (const input of ['', 'file:///path', 'https://user@example.test', 'https://@example.test',
    'https://example.test\\elsewhere.test', 'https:///example.test', 'https://[::1]', 'example.test/path']) {
    assert.throws(() => previewHostname(input), /invalid_host/, input);
  }
});

test('preview distinguishes current choices from inheritance without changing saved profiles', () => {
  const before = structuredClone(reply);
  const result = previewSite(site, reply);
  assert.equal(result.current.role, 'secondary');
  assert.equal(result.current.language.value, 'ja');
  assert.equal(result.current.timezone.value, 'Asia/Tokyo');
  assert.equal(result.inherited.language.sourceHost, 'example.test');
  assert.equal(result.inherited.language.value, 'es');
  assert.equal(result.inherited.timezone.value, 'America/Toronto');
  assert.deepEqual(reply, before);
});

test('an incomplete list never guesses the channel from an exact entry', () => {
  const mixed = structuredClone(reply);
  mixed.nrrSecondaryPolicy.siteRules = { omitted: 1, primary: [], secondary: [{ kind: 'exact', host: site }] };
  const result = previewSite(site, mixed);
  assert.equal(result.current.role, 'unknown');
  assert.equal(result.needsDecision, true);
  assert.equal(result.current.timezone.value, 'Asia/Tokyo');
  assert.equal(result.inherited.timezone.value, null);
  mixed.siteDecision = 'primary';
  assert.equal(previewSite(site, mixed).needsDecision, false);
  assert.equal(previewSite(site, mixed).current.role, 'primary');
});

test('Sites shows the compatibility recommendation only while the checked address needs it and has access', async t => {
  const mixed = structuredClone(reply);
  mixed.ok = true;
  mixed.state.regionalHostConsent = true;
  mixed.state.profiles = [];
  mixed.nrrPolicyReadStatus = 'partial';
  mixed.nrrSecondaryPolicy.siteRules = { revision: 'rules-7', omitted: 1,
    primary: [], secondary: [{ kind: 'exact', host: site }] };
  const nodes = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, { events: {}, addEventListener(type, fn) { this.events[type] = fn; } });
    return nodes.get(id);
  }
  let allowed = true;
  globalThis.document = { getElementById: node };
  globalThis.browser = { i18n: { getMessage: key => key, getUILanguage: () => 'en' },
    permissions: { contains: async () => allowed },
    runtime: { sendMessage: async () => mixed } };
  t.after(() => { delete globalThis.document; delete globalThis.browser; });
  const { setupAddressCheck } = await import('../src/ui/address-check.js');
  setupAddressCheck(() => {});
  node('address-check-input').value = site;
  const submit = () => node('address-check-form').events.submit({ preventDefault() {} });
  const status = node('address-check-status');
  await submit();
  assert.equal(status.textContent, 'regional_site_check_update');
  allowed = false;
  await submit();
  assert.equal(status.textContent, 'address_check_needs_nrr');
  allowed = true;
  mixed.siteDecision = 'primary';
  await submit();
  assert.equal(status.hidden, true);
});
