import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const script = fileURLToPath(new URL('../scripts/manifest.mjs', import.meta.url));
const geckoId = JSON.parse(readFileSync(new URL(
  '../../browser-extension/manifests/firefox.json', import.meta.url,
))).browser_specific_settings.gecko.id;
const chromiumId = 'abcdefghijklmnopabcdefghijklmnop';
const pinnedId = readFileSync(new URL(
  '../../browser-extension/manifests/chromium-id.txt', import.meta.url,
), 'utf8').trim();
const executable = process.platform === 'win32'
  ? 'C:\\Program Files\\NetRuleRouter\\nrr-browser-native-host.exe'
  : '/opt/NetRuleRouter/nrr-browser-native-host';

const run = (...args) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });

test('the browser manifest scopes the native host to exactly one extension', () => {
  for (const [family, id, allowed] of [
    ['firefox', [], { allowed_extensions: [geckoId] }],
    ['chrome', [], { allowed_origins: [`chrome-extension://${pinnedId}/`] }],
    ['edge', [], { allowed_origins: [`chrome-extension://${pinnedId}/`] }],
    ['yandex', [], { allowed_origins: [`chrome-extension://${pinnedId}/`] }],
    ['chromium', [], { allowed_origins: [`chrome-extension://${pinnedId}/`] }],
    ['chromium', [chromiumId], { allowed_origins: [`chrome-extension://${chromiumId}/`] }],
  ]) {
    const result = run(family, executable, ...id);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), {
      name: process.platform === 'win32' && family !== 'firefox'
        ? 'netrulerouter.chromium.v1' : 'netrulerouter',
      description: 'NetRuleRouter browser diagnostic host',
      path: executable,
      type: 'stdio',
      ...allowed,
    });
  }
});

test('malformed identity and non-absolute executable paths produce no manifest', () => {
  for (const args of [
    ['chrome', executable, chromiumId, pinnedId],
    ['chromium', executable, '*'],
    ['chromium', executable, `chrome-extension://${chromiumId}/`],
    ['firefox', executable, 'another@example.com'],
    ['firefox', 'nrr-browser-native-host'],
    ['firefox', '\\nrr-browser-native-host'],
    ['firefox', 'C:nrr-browser-native-host'],
    ['firefox', '//server/share/nrr-browser-native-host'],
    ['unknown', executable],
  ]) {
    const result = run(...args);
    assert.equal(result.status, 1, JSON.stringify(args));
    assert.match(result.stderr, /usage:/i);
    assert.equal(result.stdout, '');
  }
});
