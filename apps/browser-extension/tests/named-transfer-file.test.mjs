import assert from 'node:assert/strict';
import test from 'node:test';
import { exportNamedProfiles, previewNamedProfiles } from '../src/named-transfer.js';

const tokyo = { name: 'Tokyo', languageMode: 'inherit', timezone: 'Asia/Tokyo' };
const encode = profiles => JSON.stringify({ format: 'nrr-regional-profiles', version: 1, profiles });

test('only reusable settings cross browsers, even if a stored record contains unrelated fields', () => {
  const saved = { ...tokyo, id: 'existing', language: 'en', host: 'private.example', permission: true,
    regionalSnapshot: { ip: '192.0.2.3' } };
  const text = exportNamedProfiles([saved]);
  assert.deepEqual(JSON.parse(text), JSON.parse(encode([tokyo])));
  assert.equal(previewNamedProfiles(text, [saved])[0].status, 'same');
});

test('copy names in the preview are unique across local and imported profiles, without splitting Unicode', () => {
  const name = 'x'.repeat(59) + '🍀' + 'x'.repeat(3);
  const saved = [{ ...tokyo, id: 'old', name }, { ...tokyo, id: 'a', name: 'x'.repeat(59) + ' (2)' }];
  const incoming = [{ name, languageMode: 'system' }, { ...tokyo, name: 'x'.repeat(59) + ' (3)' }];
  const [copy, next] = previewNamedProfiles(encode(incoming), saved);
  assert.equal(copy.status, 'conflict');
  assert.equal(copy.target, 'x'.repeat(59) + ' (4)');
  assert.equal(next.status, 'new');
  assert.equal(next.target, incoming[1].name);
});

test('a malformed, oversized, duplicate or wrong-format library produces no selectable rows', () => {
  const profile = name => ({ ...tokyo, name });
  for (const text of [
    '{', '[]', '['.repeat(16) + ']'.repeat(16), encode([null]), encode([{}]),
    encode([{ ...tokyo, id: 'new' }]), encode([{ ...tokyo, hosts: ['other.example'] }]),
    encode([profile('QUÉBEC'), profile('Québec')]), encode([profile('evil\u202ename')]),
    encode([profile('\ud800')]), encode([profile('   ')]), encode([profile('x'.repeat(65))]),
    encode([{ ...tokyo, timezone: 'ABC/Invalid' }]), encode([{ ...tokyo, languageMode: 'route' }]),
    encode([{ ...tokyo, language: 'en' }]), encode([{ name: 'No', languageMode: 'inherit' }]),
    encode([{ name: 'Bad', languageMode: 'manual', language: 'bad tag' }]),
    encode([{ name: 'No', languageMode: 'system', extendedTimezone: true }]),
    encode(Array.from({ length: 33 }, (_, i) => profile(String(i)))),
    JSON.stringify({ ...JSON.parse(encode([])), settings: {} }), encode([tokyo]).replace('regional-profiles', 'site-exceptions'),
  ]) assert.throws(() => previewNamedProfiles(text, []), /import_invalid/u);
  assert.throws(() => previewNamedProfiles(encode([]).replace('1', '2'), []), /import_version/u);
  assert.throws(() => previewNamedProfiles('é'.repeat(32769), []), /import_size/u);
});
