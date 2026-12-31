import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { attachLanguageControls } from './options-dom.mjs';
import * as sites from '../src/ui/site-list.js';
import { decideSiteRegion } from '../src/site-region.js';

const host = 'shop.example.org';

test('time zone help names the selection for keeping the saved zone instead of suggesting a blank manual value', async () => {
  for (const locale of ['en', 'ru']) {
    const messages = JSON.parse(await readFile(new URL(`../src/_locales/${locale}/messages.json`, import.meta.url)));
    assert.ok(messages.temporary_site_keep_timezone.message.includes(messages.temporary_site_keep_timezone_short.message));
    assert.ok(messages.site_timezone_input_help.message.includes(messages.editor_reset_timezone.message));
  }
});

test('the time zone selector cannot present the language actions in either locale', async () => {
  const html = await readFile(new URL('../src/ui/options.html', import.meta.url), 'utf8');
  const select = html.split('<select id="site-timezone-mode">')[1].split('</select>')[0];
  for (const locale of ['en', 'ru']) {
    const messages = JSON.parse(await readFile(new URL(`../src/_locales/${locale}/messages.json`, import.meta.url)));
    for (const mode of ['inherit', 'manual']) {
      const key = select.split(`value="${mode}"`)[1].match(/data-i18n="([^"]+)"/u)[1];
      assert.match(messages[key].message, locale === 'ru' ? /пояс/iu : /time zone/iu);
    }
  }
});
const rules = {
  revision: 'v1', omitted: 0, defaultRoute: 'primary',
  primary: [{ kind: 'exact', host: 'login.example.org' }],
  secondary: [{ kind: 'suffix', host: 'example.org' }],
};
const reply = {
  integration: 'host-responded-unverified', nrrServiceStatus: 'negotiated',
  nrrSecondaryPolicy: { channel: 'secondary', siteRules: rules,
    language: { state: 'configured', value: 'fr-CA' },
    timezone: { state: 'configured', value: 'America/Toronto' } },
};

test('a partial list cannot assign a channel, even when a displayed domain matches', () => {
  assert.equal(sites.assignedChannel(host, reply), 'secondary');
  assert.equal(sites.assignedChannel('login.example.org', reply), 'primary');
  assert.equal(sites.assignedChannel('notexample.org', reply), 'primary');
  const mixed = { ...reply, nrrSecondaryPolicy: { siteRules: { ...rules, omitted: 1 } } };
  assert.equal(sites.assignedChannel(host, mixed), 'unknown');
  assert.equal(sites.assignedChannel(host, { ...mixed, siteDecision: 'primary' }), 'primary');
  assert.equal(sites.assignedChannel(host, { ...reply, integration: 'unavailable' }), 'unknown');
});

test('a remembered mismatch expires when a new exit has the same country and time zone', () => {
  const input = {
    host, mode: 'manual', choice: { timezone: 'Asia/Nicosia' },
    profile: { ...reply.nrrSecondaryPolicy, regionalSnapshot: { state: 'current', generation: 'a'.repeat(64) } },
  };
  const remembered = decideSiteRegion(input).acknowledgement;
  assert.equal(decideSiteRegion({ ...input, remembered }).status, 'acknowledged');
  const profile = { ...input.profile, regionalSnapshot: { state: 'current', generation: 'b'.repeat(64) } };
  assert.equal(decideSiteRegion({ ...input, remembered, profile }).status, 'conflict');
});

test('an automatic zone warns only with a current observation, never from a stale one', () => {
  const profile = { channel: 'secondary', timezone: { state: 'follow-route' },
    regionalSnapshot: { state: 'current', timezone: 'America/Toronto' } };
  const input = { host, mode: 'manual', profile, choice: { timezone: 'Asia/Nicosia' } };
  assert.equal(decideSiteRegion(input).status, 'conflict');
  profile.regionalSnapshot.state = 'stale';
  assert.equal(decideSiteRegion(input).status, 'manual-unverified');
});

test('a time zone is searchable even if there is no language override', () => {
  const rows = sites.siteRows([{ host, languageMode: 'inherit', timezone: 'Asia/Tokyo' }], null);
  assert.equal(sites.filterSites(rows, 'local', 'TOKYO')[0]?.host, host);
});

test('a popup link opens the saved time zone and saving both fields never drops the time zone', async t => {
  const nodes = new Map();
  function element(id) {
    return {
      id, hidden: false, value: '', checked: false, textContent: '', dataset: {}, events: {}, children: [],
      setAttribute() {}, focus() {}, reset() {}, scrollIntoView() {}, querySelectorAll: () => [],
      addEventListener(type, fn) { this.events[type] = fn; },
      append(...values) { this.children.push(...values); },
      replaceChildren(...values) { this.children = values; },
    };
  }
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, element(id));
    return nodes.get(id);
  }
  const form = node('profile-form');
  form.hidden = true;
  form.elements = { host: node('site-host'), includeSubdomains: node('subdomains'),
    languageMode: node('site-mode'), language: node('site-language') };
  node('global-form').elements = { languageMode: node('global-mode'), language: node('global-language') };
  for (const item of [form, node('global-form')]) attachLanguageControls(item, node);
  node('webrtc-form').elements = { acknowledge: node('acknowledge') };
  const mutations = [];
  const remembered = {};
  const registrations = { available: true, registeredHosts: [host] };
  const pageEvents = {};
  const grants = [];
  let privacyAllowed = true;
  let allSitesAllowed = false;
  const state = { revision: 3, pending: false, regionalEnabled: true,
    global: { languageMode: 'system', language: 'en' }, webRtc: { enabled: true, owned: true },
    profiles: [{ host, languageMode: 'inherit', includeSubdomains: false, timezone: 'Asia/Tokyo' }] };
  let poll;
  t.mock.method(globalThis, 'setInterval', (callback, ms) => {
    if (ms === 3000) poll = callback;
    return 1;
  });
  globalThis.document = {
    documentElement: { dataset: {} }, body: { dataset: { title: 'options_title' } },
    getElementById: node, querySelector: node, querySelectorAll: () => [], createElement: element, addEventListener(type, fn) { pageEvents[type] = fn; },
  };
  globalThis.location = { hash: '#site-profiles?host=' + host };
  globalThis.window = { addEventListener(type, fn) { pageEvents[type] = fn; } };
  globalThis.localStorage = { getItem: () => null };
  globalThis.browser = {
    i18n: { getMessage: (key, value) => value ? key + ' ' + value : key, getUILanguage: () => 'en' },
    privacy: { network: { webRTCIPHandlingPolicy: {
      onChange: { addListener(fn) { pageEvents.webRtc = fn; } },
    } } },
    storage: { local: { get: async () => remembered, set: async value => Object.assign(remembered, value) } },
    permissions: {
      contains: async scope => scope.permissions?.includes('privacy') ? privacyAllowed
        : scope.origins?.includes('*://*/*') ? allSitesAllowed : true,
      request: async scope => { grants.push(scope); return true; },
      onRemoved: { addListener(fn) { const previous = pageEvents.removed; pageEvents.removed = e => { previous?.(e); fn(e); }; } },
      onAdded: { addListener(fn) { const previous = pageEvents.added; pageEvents.added = e => { previous?.(e); fn(e); }; } },
    },
    scripting: { getRegisteredContentScripts: async () => [], registerContentScripts() {},
      updateContentScripts() {}, unregisterContentScripts() {} },
    runtime: { getManifest: () => ({ permissions: ['scripting'] }), sendMessage: async message => {
      if (message.type !== 'getState' && message.type !== 'getIntegration') mutations.push(message);
      if (message.type === 'setWebRtc' && !message.enabled && state.pendingWebRtc) {
        return { ok: false, error: 'apply_failed' };
      }
      return { ok: true, ...reply, state, capabilities: { webRtc: true },
        localTimezones: structuredClone(registrations) };
    } },
  };
  t.after(() => {
    for (const key of ['browser', 'document', 'window', 'location', 'localStorage', 'confirm']) delete globalThis[key];
  });
  await import('../src/ui/options.js');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(form.hidden, false, node('notice').textContent);
  assert.equal(form.elements.host.value, host);
  assert.equal(node('site-timezone-value').value, 'Asia/Tokyo');
  assert.equal(node('nrr-remember-mismatch').hidden, false);
  assert.deepEqual(mutations, []);
  assert.deepEqual(grants, []);
  form.elements.languageMode.value = 'manual';
  form.elements.language.value = 'ja';
  node('site-timezone-value').value = 'Europe/Paris';
  await form.events.submit({ preventDefault() {} });
  assert.deepEqual(grants, [{ origins: ['*://shop.example.org/*'] }]);
  assert.equal(mutations.length, 1);
  assert.equal(mutations[0].profile.timezone, 'Europe/Paris');
  assert.equal(mutations[0].profile.language, 'ja');
  assert.equal(mutations[0].baseRevision, 3);
  assert.equal(form.hidden, true);

  const row = () => node('profile-list').children.find(item => item.children[0].children[0].textContent === host);
  const description = () => row().children[0].children.map(item => item.textContent);
  const edit = () => row().children[1].events.click();
  const cancel = () => { if (!form.hidden) node('cancel-profile').events.click(); };
  await t.test('changing the same options tab hash opens the temporary editor without losing an existing draft', async () => {
    const target = 'held.example.org';
    globalThis.location.hash = '#site-profiles?host=' + target + '&temporary=1';
    pageEvents.hashchange?.();
    assert.equal(form.hidden, false);
    assert.equal(form.elements.host.value, target);
    assert.equal(node('site-duration').value, '15');
    node('site-timezone-value').value = 'Europe/Paris';
    globalThis.location.hash = '#site-profiles?host=another.example.org';
    pageEvents.hashchange?.();
    assert.equal(form.elements.host.value, target);
    assert.equal(node('site-timezone-value').value, 'Europe/Paris');
  });
  cancel();
  await t.test('an existing all-sites grant does not prompt again for a local exception', async () => {
    allSitesAllowed = true;
    pageEvents.added({ origins: ['*://*/*'] });
    await new Promise(resolve => setImmediate(resolve));
    grants.length = mutations.length = 0;
    edit();
    form.elements.languageMode.value = 'manual';
    form.elements.language.value = 'ja';
    node('site-timezone-value').value = 'Europe/Paris';
    await form.events.submit({ preventDefault() {} });
    assert.deepEqual(mutations.map(m => m.type), ['saveProfile']);
    assert.deepEqual(grants, []);
  });
  cancel();
  await t.test('a revoked all-sites grant needs a new exact permission from the save gesture', async () => {
    allSitesAllowed = false;
    pageEvents.removed({ origins: ['*://*/*'] });
    grants.length = mutations.length = 0;
    edit();
    form.elements.languageMode.value = 'manual';
    form.elements.language.value = 'ja';
    const saving = form.events.submit({ preventDefault() {} });
    const immediate = structuredClone(grants);
    await saving;
    assert.deepEqual(immediate, [{ origins: ['*://shop.example.org/*'] }]);
  });
  cancel();
  await t.test('changing from inherited to browser language invalidates a remembered zone mismatch', async () => {
    edit();
    await new Promise(resolve => setImmediate(resolve));
    await node('nrr-remember-mismatch').events.click();
    assert.equal(node('nrr-remember-mismatch').hidden, true);
    form.elements.languageMode.value = 'system';
    form.events.change();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('nrr-remember-mismatch').hidden, false);
  });
  cancel();
  Object.assign(state.profiles[0], { languageMode: 'manual', language: 'ja', includeSubdomains: true });
  await t.test('clearing a zone never requests subdomain access for an unchanged language', async () => {
    grants.length = 0;
    mutations.length = 0;
    edit();
    node('restore-site-timezone').events.click();
    await form.events.submit({ preventDefault() {} });
    assert.equal(mutations[0]?.profile.timezone, null);
    assert.deepEqual(grants, []);
  });
  cancel();
  await t.test('a wildcard language never makes the zone look inherited by subdomains', () => {
    assert.ok(description().some(line => line.includes('list_manual') && line.includes('list_subdomains')));
    assert.ok(description().some(line => line.includes('Asia/Tokyo') && line.includes('list_exact')));
  });
  await t.test('saving a temporary time zone requests only the exact host and retains the permanent language', async () => {
    grants.length = mutations.length = 0;
    edit();
    const duration = node('site-duration');
    duration.value = '60';
    duration.events.change();
    form.elements.languageMode.value = 'inherit';
    node('site-timezone-value').value = 'Europe/Paris';
    await form.events.submit({ preventDefault() {} });
    assert.deepEqual(grants, [{ origins: [`*://${host}/*`] }]);
    assert.deepEqual(mutations, [{ type: 'setTemporarySiteException', host, durationMinutes: 60,
      timezone: 'Europe/Paris', baseRevision: 3, confirmed: true }]);
    assert.deepEqual(state.profiles, [{ host, languageMode: 'manual', language: 'ja',
      includeSubdomains: true, timezone: 'Asia/Tokyo' }]);
  });
  await t.test('cancelling removal of all settings leaves the record and the draft intact', async () => {
    mutations.length = 0;
    globalThis.confirm = () => false;
    edit();
    form.elements.languageMode.value = 'inherit';
    node('restore-site-timezone').events.click();
    await form.events.submit({ preventDefault() {} });
    assert.deepEqual(mutations, []);
    assert.equal(form.hidden, false);
  });
  cancel();
  await t.test('returning after revoking access refreshes registration status without discarding the draft', async () => {
    assert.ok(description().some(line => line.includes('popup_summary_registered')));
    edit();
    node('site-timezone-value').value = 'Europe/Paris';
    registrations.registeredHosts = [];
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('site-timezone-value').value, 'Europe/Paris');
    assert.ok(description().some(line => line.includes('popup_summary_pending')));
  });
  cancel();
  await t.test('a mismatched WebRTC readback cannot produce a success banner', async () => {
    const form = node('webrtc-form');
    state.webRtc = { enabled: true, owned: false };
    node('webrtc-mode').value = 'public';
    form.elements.acknowledge.checked = true;
    await form.events.submit({ preventDefault() {} });
    assert.notEqual(node('notice').textContent, 'webrtc_saved');
    assert.equal(mutations.at(-1).mode, 'public');
    state.webRtc = { enabled: true, owned: true };
    node('webrtc-mode').value = 'strict';
  });
  await t.test('revoking privacy retires the previous WebRTC success banner', async () => {
    const form = node('webrtc-form');
    form.elements.acknowledge.checked = true;
    await form.events.submit({ preventDefault() {} });
    const notice = node('notice');
    assert.equal(notice.textContent, 'webrtc_saved');
    assert.equal(notice.hidden, false);
    state.webRtc = { enabled: true, owned: false };
    privacyAllowed = false;
    pageEvents.removed({ permissions: ['privacy'] });
    await new Promise(resolve => setImmediate(resolve));
    const stale = !notice.hidden && notice.textContent === 'webrtc_saved';
    state.webRtc = { enabled: true, owned: true };
    privacyAllowed = true;
    pageEvents.added({ permissions: ['privacy'] });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(stale, false);
  });
  await t.test('losing privacy updates WebRTC ownership without replacing a draft or requesting access', async () => {
    grants.length = 0;
    mutations.length = 0;
    edit();
    node('site-timezone-value').value = 'Europe/Paris';
    node('global-language').value = 'fr';
    assert.equal(node('webrtc-state').textContent, 'webrtc_owned');
    state.webRtc = { enabled: true, owned: false };
    pageEvents.removed({ permissions: ['privacy'] });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(node('webrtc-state').textContent, 'webrtc_drift');
    assert.equal(node('site-timezone-value').value, 'Europe/Paris');
    assert.equal(node('global-language').value, 'fr');
    assert.deepEqual(grants, []);
    assert.deepEqual(mutations, []);
  });
  cancel();
  await t.test('losing WebRTC control while options stay open clears stale success without changing drafts', async () => {
    privacyAllowed = true;
    state.webRtc = { enabled: true, owned: false };
    const notice = node('notice');
    notice.dataset.key = 'webrtc_saved';
    notice.hidden = false;
    node('global-language').value = 'unsaved';
    const previous = mutations.length;
    pageEvents.webRtc?.();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(notice.hidden, true);
    assert.equal(node('webrtc-state').textContent, 'webrtc_drift');
    assert.equal(node('global-language').value, 'unsaved');
    assert.equal(mutations.length, previous);
  });
  await t.test('a failed WebRTC restore remains reachable until cleanup is confirmed', async () => {
    grants.length = 0;
    mutations.length = 0;
    const restore = node('webrtc-restore');
    state.webRtc = { enabled: false, owned: false };
    state.pendingWebRtc = true;
    await restore.events.click();
    assert.equal(mutations[0]?.type, 'setWebRtc');
    assert.equal(mutations[0]?.enabled, false);
    assert.equal(restore.hidden, false);
    pageEvents.added({ permissions: ['privacy'] });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(restore.hidden, false);
    state.pendingWebRtc = false;
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(restore.hidden, true);
    assert.deepEqual(grants, []);
    assert.equal(mutations.length, 1);
  });
  async function checkRemovalGrant(staleReads, revoke = false) {
    grants.length = 0;
    mutations.length = 0;
    const allow = node('webrtc-allow-removal');
    const notice = node('notice');
    notice.hidden = true;
    privacyAllowed = false;
    state.webRtc = { enabled: false, owned: false };
    state.pending = state.pendingWebRtc = true;
    pageEvents.removed({ permissions: ['privacy'] });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(allow.hidden, false);
    assert.deepEqual(grants, []);
    const { permissions, runtime } = globalThis.browser;
    const request = permissions.request;
    const send = runtime.sendMessage;
    let reads = 0;
    permissions.request = async scope => {
      grants.push(scope);
      privacyAllowed = true;
      if (!staleReads && !revoke) state.pending = state.pendingWebRtc = false;
      if (staleReads !== 2) pageEvents.added({ permissions: ['privacy'] });
      return true;
    };
    runtime.sendMessage = async message => {
      const result = await send(message);
      if (message.type !== 'getState') return result;
      // Runtime messages are snapshots. A later cleanup must not modify an earlier reply.
      const response = structuredClone(result);
      reads++;
      if (staleReads === 2 && reads === 1) pageEvents.added({ permissions: ['privacy'] });
      if (revoke && reads === 1) {
        // A stale clean reply arrives after access was lost. The real removal is still pending.
        response.state.pending = response.state.pendingWebRtc = false;
        privacyAllowed = false;
        pageEvents.removed({ permissions: ['privacy'] });
      } else if (reads === staleReads) {
        state.pending = state.pendingWebRtc = false;
      }
      return response;
    };
    try {
      await allow.events.click();
      if (revoke) assert.ok(notice.hidden || notice.textContent !== 'webrtc_restored');
      await new Promise(resolve => setImmediate(resolve));
      assert.deepEqual(grants, [{ permissions: ['privacy'] }]);
      assert.deepEqual(mutations, []);
      if (revoke) {
        assert.equal(privacyAllowed, false);
        assert.ok(notice.hidden || notice.textContent !== 'webrtc_restored');
        assert.equal(node('webrtc-state').textContent, 'webrtc_removal_pending');
        assert.equal(allow.hidden, false);
        return;
      }
      assert.equal(notice.hidden, false);
      assert.equal(notice.textContent, 'webrtc_restored');
      assert.equal(notice.dataset.tone, 'success');
      assert.equal(allow.hidden, true);
      assert.equal(node('webrtc-restore').hidden, true);
      assert.equal(node('webrtc-state').textContent, 'webrtc_unchanged');
    } finally {
      permissions.request = request;
      runtime.sendMessage = send;
      privacyAllowed = true;
      state.pending = state.pendingWebRtc = false;
    }
  }
  await t.test('a pending WebRTC removal can request privacy without enabling the restriction', () => checkRemovalGrant(0));
  await t.test('a stale pending reply after privacy grant cannot hide a confirmed removal', () => checkRemovalGrant(1));
  await t.test('a late privacy event and two stale replies still report the confirmed removal', () => checkRemovalGrant(2));
  await t.test('revocation during readback invalidates a stale WebRTC removal confirmation', () => checkRemovalGrant(0, true));
  await t.test('release and revoke is explicit, and the permission can still be revoked after a separate restore', async () => {
    const release = node('webrtc-release');
    const notice = node('notice');
    const runtime = browser.runtime;
    const send = runtime.sendMessage;
    const saved = structuredClone(state);
    grants.length = mutations.length = 0;
    state.webRtc = { enabled: true, owned: true };
    privacyAllowed = true;
    let failed = true;
    runtime.sendMessage = async message => {
      if (message.type !== 'releaseWebRtcAndRevoke') return send(message);
      mutations.push(message);
      state.webRtc = { enabled: false, owned: false };
      state.pendingWebRtc = false;
      state.revision++;
      if (failed) return { ok: false, error: 'privacy_revoke_failed' };
      privacyAllowed = false;
      pageEvents.removed({ permissions: ['privacy'] });
      return { ok: true };
    };
    try {
      pageEvents.visibilitychange();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(release.hidden, false);
      assert.equal(release.textContent, 'webrtc_release');
      assert.deepEqual(mutations, []);
      await release.events.click();
      assert.deepEqual(mutations, [{ type: 'releaseWebRtcAndRevoke', confirmed: true, baseRevision: saved.revision }]);
      assert.equal(notice.textContent, 'error_privacy_revoke_failed');
      assert.equal(release.hidden, false);
      assert.equal(release.textContent, 'webrtc_revoke_only');
      failed = false;
      await release.events.click();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(mutations[1].baseRevision, saved.revision + 1);
      assert.equal(notice.textContent, 'webrtc_released');
      assert.equal(release.hidden, true);
      await release.events.click();
      assert.equal(mutations.length, 2);
      assert.deepEqual(grants, []);
      privacyAllowed = true;
      pageEvents.added({ permissions: ['privacy'] });
      await new Promise(resolve => setImmediate(resolve));
      assert.ok(notice.hidden || notice.textContent !== 'webrtc_released');
    } finally {
      Object.assign(state, saved);
      runtime.sendMessage = send;
      privacyAllowed = true;
    }
  });
  await t.test('a browser permission prompt shows a waiting state and a refusal never writes WebRTC', async () => {
    node('webrtc-mode').value = 'strict';
    const saved = browser.permissions.request;
    let answer;
    browser.permissions.request = () => new Promise(resolve => { answer = resolve; });
    mutations.length = 0;
    const form = node('webrtc-form');
    form.elements.acknowledge.checked = true;
    const request = form.events.submit({ preventDefault() {} });
    const during = node('webrtc-permission-wait').hidden;
    answer(false);
    await request;
    browser.permissions.request = saved;
    assert.equal(during, false);
    assert.equal(node('webrtc-permission-wait').hidden, true);
    assert.equal(node('notice').textContent, 'error_permission_denied');
    assert.deepEqual(mutations, []);
  });
  await t.test('restoring inheritance from the site list removes a browser time zone even without a city', async () => {
    globalThis.confirm = () => true;
    mutations.length = grants.length = 0;
    state.profiles = [{ host, languageMode: 'inherit', includeSubdomains: false, timezoneMode: 'system' }];
    registrations.registeredHosts = [];
    registrations.systemHosts = [host];
    node('profile-filter').value = 'local';
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    await row().children[2].events.click();
    assert.deepEqual(mutations, [{ type: 'deleteSiteOverrides', host, baseRevision: state.revision, confirmed: true }]);
    assert.deepEqual(grants, []);
  });
  await t.test('a failed zone removal stays visible and can be retried after the profile disappeared', async () => {
    globalThis.confirm = () => true;
    mutations.length = 0;
    grants.length = 0;
    state.profiles = [];
    state.pendingTimezones = [host];
    node('profile-filter').value = 'local';
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    assert.ok(row(), 'pending cleanup disappeared from the site list');
    assert.ok(description().some(line => line.includes('timezone_removal_pending')));
    await row().children[2].events.click();
    assert.equal(mutations[0]?.type, 'deleteSiteOverrides');
    assert.equal(mutations[0]?.host, host);
    assert.deepEqual(grants, []);
  });
  async function expiryFixture(t, other) {
    const { runtime } = browser;
    const send = runtime.sendMessage;
    t.after(() => { cancel(); runtime.sendMessage = send; });
    const start = Date.UTC(2026, 11, 30, 12);
    let now = start;
    t.mock.method(Date, 'now', () => now);
    const next = { ...state, revision: state.revision + 1, regionalEnabled: false, pending: false,
      pendingWebRtc: false, pendingTimezones: [], profiles: [{ host, languageMode: 'manual', language: 'ja',
        includeSubdomains: false, timezone: 'Asia/Tokyo' }],
      temporarySiteExceptions: [{ host: other, startedAt: start, expiresAt: start + 900000, timezone: 'Europe/Berlin' }] };
    runtime.sendMessage = async message => {
      if (message.type === 'getIntegration') return { ok: true, integration: 'disconnected' };
      if (message.type === 'getState') return { ok: true, integration: 'disconnected',
        state: structuredClone(next), capabilities: { webRtc: true }, localTimezones: { available: true, registeredHosts: [host] } };
      return send(message);
    };
    node('profile-filter').value = 'local';
    await node('global-form').events.submit({ preventDefault() {} });
    grants.length = mutations.length = 0;
    const temporaryVisible = () => node('profile-list').children.some(item =>
      item.children.some(button => button.textContent === 'temporary_site_end'));
    assert.ok(temporaryVisible());
    edit();
    node('site-timezone-value').value = 'Europe/Paris';
    node('global-language').value = 'unsaved';
    return async (change, visibility = false) => {
      now += 900001;
      delete next.temporarySiteExceptions;
      next.revision++;
      change?.(next);
      if (visibility) pageEvents.visibilitychange();
      else await poll();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(node('site-timezone-value').value, 'Europe/Paris');
      assert.equal(node('global-language').value, 'unsaved');
      assert.deepEqual(grants, []);
      assert.deepEqual(mutations, []);
      return { next, temporaryVisible };
    };
  }
  await t.test('an offline visible list drops an expired row without invalidating an unrelated draft', async t => {
    const expire = await expiryFixture(t, 'elsewhere.example.org');
    const { next, temporaryVisible } = await expire();
    assert.equal(temporaryVisible(), false);
    await form.events.submit({ preventDefault() {} });
    assert.equal(mutations[0]?.type, 'saveProfile');
    assert.equal(mutations[0].baseRevision, next.revision);
    assert.equal(mutations[0].profile.timezone, 'Europe/Paris');
  });
  await t.test('coming back to a visible editor drops an expired row without adopting concurrent profile edits', async t => {
    const expire = await expiryFixture(t, 'elsewhere.example.org');
    const { temporaryVisible } = await expire(next => { next.profiles[0].language = 'de'; }, true);
    assert.equal(temporaryVisible(), false);
    await form.events.submit({ preventDefault() {} });
    assert.equal(node('notice').textContent, 'error_conflict');
    assert.deepEqual(mutations, []);
    assert.deepEqual(grants, []);
  });
  await t.test('expiry on the edited site cannot silently renew an old exception', async t => {
    const expire = await expiryFixture(t, host);
    const { temporaryVisible } = await expire();
    assert.equal(temporaryVisible(), false);
    await form.events.submit({ preventDefault() {} });
    assert.equal(node('notice').textContent, 'error_conflict');
    assert.deepEqual(mutations, []);
    assert.deepEqual(grants, []);
  });
  await t.test('returning to the list shows a browser time zone saved in a second options tab', async t => {
    cancel();
    const send = browser.runtime.sendMessage;
    t.after(() => { cancel(); browser.runtime.sendMessage = send; });
    const next = { ...state, revision: state.revision + 10, pendingTimezones: [], profiles: [] };
    browser.runtime.sendMessage = async message => message.type === 'getState'
      ? { ok: true, integration: 'disconnected', state: structuredClone(next), capabilities: { webRtc: true },
        localTimezones: { available: true, registeredHosts: [], systemHosts: [host] } }
      : send(message);
    await node('global-form').events.submit({ preventDefault() {} });
    mutations.length = grants.length = 0;
    node('profile-filter').value = 'local';
    node('global-language').value = 'unsaved';
    next.revision++;
    next.profiles = [{ host, languageMode: 'inherit', includeSubdomains: false, timezoneMode: 'system' }];
    pageEvents.visibilitychange();
    await new Promise(resolve => setImmediate(resolve));
    assert.ok(row(), 'the site saved in another tab is missing');
    edit();
    assert.equal(node('site-timezone-mode').value, 'system');
    assert.equal(node('global-language').value, 'unsaved');
    assert.deepEqual(mutations, []);
    assert.deepEqual(grants, []);
  });
});
