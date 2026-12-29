// Run with Node 22+ from the repository root.
// The parser and the byte limit are the same ones used by the extension.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { MAX_TRANSFER_BYTES, exportSiteExceptions, parseSiteExceptions } from '../../apps/browser-extension/src/profile-transfer.js';

const seed = readFileSync(new URL('../corpus/browser_site_exceptions/basic.json', import.meta.url), 'utf8');
const count = Number(process.argv[2] ?? 10000);
if (!Number.isSafeInteger(count) || count < 1 || count > 100000) throw new Error('Invalid iteration count');
let random = 0x746e5272;
function next(limit) {
  random ^= random << 13;
  random ^= random >>> 17;
  random ^= random << 5;
  return (random >>> 0) % limit;
}

for (let index = 0; index < count; index++) {
  let value = seed;
  for (let edit = 0, edits = 1 + next(12); edit < edits; edit++) {
    const offset = next(value.length + 1);
    const added = ['{', '}', '[', ']', '"', '\\', ',', '\u0000', 'é', ' ', 'null', 'true', '0', 'a', '🌍'][next(15)];
    value = value.slice(0, offset) + (next(3) ? added : '') + value.slice(offset + next(4));
  }
  if (index % 2048 === 0) value = ' '.repeat(MAX_TRANSFER_BYTES + 1) + value;
  let parsed;
  try { parsed = parseSiteExceptions(value); }
  catch (error) {
    assert.match(error.message, /^import_(invalid|size|version)$/u);
    continue;
  }
  assert.deepEqual(parseSiteExceptions(exportSiteExceptions(parsed)), parsed);
}
console.log(`browser_site_exceptions: ${count} cases`);
