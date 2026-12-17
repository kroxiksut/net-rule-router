import assert from 'node:assert/strict';
import test from 'node:test';
import { filterSites, siteRows } from '../src/ui/site-list.js';

test('removing a local exception leaves the NRR assignment and a single row per host', () => {
  const profile = { host: 'shop.example', languageMode: 'manual', language: 'fr-CA' };
  const assignments = { primary: ['news.example'], secondary: ['shop.example', 'shop.example'] };
  const rows = siteRows([profile], assignments);
  assert.deepEqual(filterSites(rows, 'local', ''), [
    { host: 'shop.example', profile, channels: ['secondary'] },
  ]);
  assert.equal(filterSites(rows, 'primary', 'NEWS').length, 1);
  assert.deepEqual(filterSites(siteRows([], assignments), 'secondary', 'shop'), [
    { host: 'shop.example', profile: null, channels: ['secondary'] },
  ]);
});
