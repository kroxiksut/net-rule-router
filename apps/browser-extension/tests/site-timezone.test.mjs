import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { regionalTimezone, siteTimezone } from '../src/site-timezone.js';

test('the site override affects only default formatting on the selected top-level host and can be removed', async () => {
  const scripts = new Map();
  const api = {
    runtime: { getManifest: () => ({ permissions: ['scripting'] }), getURL: path => `data:text/plain,${path}` },
    permissions: { contains: async ({ origins }) => origins[0] === '*://b.example/*' },
    scripting: {
      getRegisteredContentScripts: async () => [...scripts.values()],
      registerContentScripts: async entries => entries.forEach(entry => scripts.set(entry.id, entry)),
      updateContentScripts: async entries => entries.forEach(entry => scripts.set(entry.id, entry)),
      unregisterContentScripts: async ({ ids }) => ids.forEach(id => scripts.delete(id)),
    },
  };
  const render = async (hostname, topLevel, options = '') => {
    const location = new URL('https://' + hostname);
    const window = { origin: location.origin, location };
    window.top = topLevel ? window : {};
    const sandbox = vm.createContext({ window, location });
    const matches = pattern => {
      const domain = pattern.slice(4, -2);
      return domain === '*' || domain === hostname || (domain.startsWith('*.')
        && (hostname === domain.slice(2) || hostname.endsWith(domain.slice(1))));
    };
    for (const script of scripts.values()) {
      if ((!topLevel && !script.allFrames) || !script.matches.some(matches) || script.excludeMatches?.some(matches)) continue;
      for (const path of script.js) {
        const code = await readFile(new URL('../dist/chromium/' + path, import.meta.url), 'utf8');
        vm.runInContext(code, sandbox);
      }
    }
    return vm.runInContext(`Intl.DateTimeFormat('en'${options}).resolvedOptions().timeZone`, sandbox);
  };
  const original = await render('b.example', true);
  const plan = {
    timezone: 'Asia/Tokyo',
    assignments: {
      defaultRoute: 'secondary',
      primary: [{ kind: 'suffix', host: 'a.example' }],
      secondary: [{ kind: 'exact', host: 'allowed.a.example' }],
    },
  };
  await regionalTimezone(api, plan);
  assert.equal(await render('a.example', true), original);
  assert.equal(await render('allowed.a.example', true), 'Asia/Tokyo');
  assert.equal(await render('b.example', true), 'Asia/Tokyo');
  await assert.rejects(siteTimezone(api, 'a.example', 'Asia/Nicosia'), /permission_required/);
  await assert.rejects(siteTimezone(api, 'b.example', 'Fake/Zone'), /invalid_timezone/);
  await siteTimezone(api, 'b.example', 'America/Toronto');
  await regionalTimezone(api, plan);
  assert.equal(await render('a.example', true), original);
  assert.equal(await render('b.example', false), original);
  assert.equal(await render('b.example', true), 'America/Toronto');
  assert.equal(await render('b.example', true, ", {timeZone: 'UTC'}"), 'UTC');
  await siteTimezone(api, 'b.example', 'Asia/Tokyo');
  assert.equal(await render('b.example', true), 'Asia/Tokyo');
  await siteTimezone(api, 'b.example', null);
  await regionalTimezone(api, plan);
  assert.equal(await render('b.example', true), 'Asia/Tokyo');
  await regionalTimezone(api, null);
  assert.equal(await render('b.example', true), original);
});
