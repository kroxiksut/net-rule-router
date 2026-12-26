import assert from 'node:assert/strict';
import test from 'node:test';
import { filterSites, siteRows } from '../src/ui/site-list.js';

test('removing a local exception leaves the NRR assignment and a single row per host', () => {
  const profile = { host: 'shop.example', languageMode: 'manual', language: 'fr-CA' };
  const assignments = {
    primary: [{ kind: 'exact', host: 'news.example' }],
    secondary: [{ kind: 'exact', host: 'shop.example' }, { kind: 'exact', host: 'shop.example' }],
  };
  const rows = siteRows([profile], assignments);
  assert.deepEqual(filterSites(rows, 'local', ''), [
    { host: 'shop.example', profile, channels: ['secondary'] },
  ]);
  assert.equal(filterSites(rows, 'primary', 'NEWS').length, 1);
  assert.deepEqual(filterSites(siteRows([], assignments), 'secondary', 'shop'), [
    { host: 'shop.example', profile: null, channels: ['secondary'] },
  ]);
});

test('a suffix is a rule row while its apex and child exceptions keep their connection labels', () => {
  const assignments = {
    primary: [{ kind: 'exact', host: 'media.example' }],
    secondary: [{ kind: 'suffix', host: 'media.example' }],
  };
  const profile = { host: 'player.media.example', languageMode: 'manual', language: 'fr-CA' };
  const rows = siteRows([profile], assignments);
  assert.deepEqual(rows.map(row => [row.host, row.channels]), [
    ['*.media.example', ['secondary']],
    ['media.example', ['primary']],
    ['player.media.example', ['secondary']],
  ]);
  assert.equal(filterSites(rows, 'local', '')[0].profile, profile);
});
