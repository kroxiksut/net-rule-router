import assert from 'node:assert/strict';
import test from 'node:test';

test('city preview follows local midnight and seasonal offset, not a fixed country offset', async () => {
  const { timezonePreview } = await import('../src/ui/timezone-picker.js');
  const winter = new Date('2026-01-15T04:30:00Z');
  const summer = new Date('2026-07-15T04:30:00Z');
  assert.match(timezonePreview('America/Toronto', 'en-GB', winter), /23:30.*GMT-05:00/);
  assert.match(timezonePreview('America/Toronto', 'en-GB', summer), /00:30.*GMT-04:00/);
  assert.match(timezonePreview('Asia/Tokyo', 'en-GB', summer), /13:30.*GMT\+09:00/);
  assert.equal(timezonePreview('abc/Invalid', 'ru', summer), '');
  assert.equal(timezonePreview('', 'ru', summer), '');
});

test('a time zone can be selected by city before saving any site', async () => {
  const { zoneCatalog } = await import('../src/ui/timezone-picker.js');
  const list = zoneCatalog(['Europe/Paris', 'America/New_York', 'Europe/Paris']);
  assert.ok(list.some(item => item.value === 'America/New_York' && item.label.includes('New York')));
  assert.equal(list.filter(item => item.value === 'Europe/Paris').length, 1);
  assert.ok(list.some(item => item.value === 'UTC'));
});
