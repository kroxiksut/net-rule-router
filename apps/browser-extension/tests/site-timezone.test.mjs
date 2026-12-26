import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { regionalTimezone, siteTimezone } from '../src/site-timezone.js';

test('the site override affects only default formatting on the selected top-level host and can be removed', async () => {
  const scripts = new Map();
  const api = {
    permissions: { contains: async ({ origins }) => origins[0] === '*://b.example/*' },
    userScripts: {
      getScripts: async () => [...scripts.values()],
      register: async entries => entries.forEach(entry => scripts.set(entry.id, entry)),
      update: async entries => entries.forEach(entry => scripts.set(entry.id, entry)),
      unregister: async ({ ids }) => ids.forEach(id => scripts.delete(id)),
    },
  };
  const render = (hostname, topLevel, options = '') => {
    const window = {};
    window.top = topLevel ? window : {};
    const sandbox = vm.createContext({ window, location: { hostname, protocol: 'https:' } });
    for (const script of scripts.values()) vm.runInContext(script.js[0].code, sandbox);
    return vm.runInContext(`Intl.DateTimeFormat('en'${options}).resolvedOptions().timeZone`, sandbox);
  };
  const original = render('b.example', true);
  const plan = {
    timezone: 'Asia/Tokyo',
    assignments: {
      defaultRoute: 'secondary',
      primary: [{ kind: 'suffix', host: 'a.example' }],
      secondary: [{ kind: 'exact', host: 'allowed.a.example' }],
    },
  };
  await regionalTimezone(api, plan);
  assert.equal(render('a.example', true), original);
  assert.equal(render('allowed.a.example', true), 'Asia/Tokyo');
  assert.equal(render('b.example', true), 'Asia/Tokyo');
  await assert.rejects(siteTimezone(api, 'a.example', 'Asia/Nicosia'), /permission_required/);
  await assert.rejects(siteTimezone(api, 'b.example', 'Fake/Zone'), /invalid_timezone/);
  await siteTimezone(api, 'b.example', 'America/Toronto');
  await regionalTimezone(api, plan);
  assert.equal(render('a.example', true), original);
  assert.equal(render('b.example', false), original);
  assert.equal(render('b.example', true), 'America/Toronto');
  assert.equal(render('b.example', true, ", {timeZone: 'UTC'}"), 'UTC');
  await siteTimezone(api, 'b.example', 'Asia/Tokyo');
  assert.equal(render('b.example', true), 'Asia/Tokyo');
  await siteTimezone(api, 'b.example', null);
  await regionalTimezone(api, plan);
  assert.equal(render('b.example', true), 'Asia/Tokyo');
  await regionalTimezone(api, null);
  assert.equal(render('b.example', true), original);
});
