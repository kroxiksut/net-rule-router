import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectOpenSite, openNrrDiagnostics } from '../src/ui/site-diagnostics.js';

const tab = { id: 8, url: 'https://example.test/a?token=private' };
const values = { language: 'en-US', languages: ['en-US', 'en'], timezone: 'Asia/Tokyo' };

function browser() {
  const calls = [];
  let active = tab;
  const api = {
    tabs: { query: async () => [active] },
    scripting: { executeScript: async request => {
      calls.push(request);
      return [{ frameId: 0, result: values }];
    } },
  };
  return { api, calls, navigate: () => { active = { ...tab, url: 'https://example.test/other' }; } };
}

test('diagnosis reads only the top document in the page world on explicit invocation', async () => {
  const h = browser();
  assert.deepEqual(await inspectOpenSite(h.api, tab), values);
  assert.equal(h.calls.length, 1);
  assert.deepEqual(h.calls[0].target, { tabId: 8, frameIds: [0] });
  assert.equal(h.calls[0].world, 'MAIN');
});

test('page check detects a summer-only difference between Date formatting and the reported zone', async () => {
  const h = browser();
  const read = async dateTimes => {
    h.api.scripting.executeScript = async () => [{ frameId: 0, result: {
      ...values, timezone: 'America/Toronto', dateTimes,
    } }];
    return (await inspectOpenSite(h.api, tab)).dateFormatting;
  };
  assert.equal(await read(['07:15', '07:15']), 'differs');
  assert.equal(await read(['07:15', '08:15']), 'matches');
  for (const bad of [null, ['07:15'], ['07:15', '25:15'], ['07:15', '08:15', '11:00'], ['07:15', {}]]) {
    assert.equal(await read(bad), 'unknown');
  }
});

test('the actual top-page probe reads localized Date times without changing Date or the page', async () => {
  const h = browser();
  const original = Date.prototype.toLocaleTimeString;
  h.api.scripting.executeScript = async ({ func }) => [{ frameId: 0, result: func() }];
  const result = await inspectOpenSite(h.api, tab);
  assert.equal(result.dateFormatting, 'matches');
  assert.equal(Date.prototype.toLocaleTimeString, original);
});

test('a different active document is rejected before and after the read', async () => {
  const h = browser();
  h.navigate();
  await assert.rejects(inspectOpenSite(h.api, tab), /site_diag_changed/);
  assert.equal(h.calls.length, 0);
  const racing = browser();
  racing.api.scripting.executeScript = async () => {
    racing.navigate();
    return [{ frameId: 0, result: values }];
  };
  await assert.rejects(inspectOpenSite(racing.api, tab), /site_diag_changed/);
});

test('missing permission, a non-web tab and malformed page values never appear measured', async () => {
  const h = browser();
  h.api.scripting.executeScript = async () => { throw new Error('inaccessible'); };
  await assert.rejects(inspectOpenSite(h.api, tab), /site_diag_unavailable/);
  await assert.rejects(inspectOpenSite(h.api, { ...tab, url: 'chrome://settings/' }), /site_diag_unavailable/);
  h.api.scripting.executeScript = async () => [{ frameId: 0, result: { ...values, timezone: 'a'.repeat(500) } }];
  assert.deepEqual(await inspectOpenSite(h.api, tab), { ...values, timezone: null });
});

test('opening NRR requires existing permission, transmits no page data and verifies the response', async () => {
  let allowed = false;
  let valid = false;
  const seen = [];
  const api = {
    ...browser().api,
    permissions: { contains: async () => allowed },
    runtime: {
      getURL: () => 'chrome-extension://test/',
      getPlatformInfo: async () => ({ os: 'win' }),
      sendNativeMessage: async (host, request) => {
        seen.push([host, request]);
        return { ...request, opened: true, requestId: valid ? request.requestId : 'other' };
      },
    },
  };
  assert.equal(await openNrrDiagnostics(api), false);
  assert.deepEqual(seen, []);
  allowed = true;
  assert.equal(await openNrrDiagnostics(api), false);
  valid = true;
  assert.equal(await openNrrDiagnostics(api), true);
  assert.equal(seen[1][0], 'netrulerouter.chromium.v1');
  assert.deepEqual(Object.keys(seen[1][1]).sort(), ['protocol', 'requestId', 'type']);
});
