import { readFileSync } from 'node:fs';

const [family, executable, ...ids] = process.argv.slice(2);
const localAbsolutePath = process.platform === 'win32' ? /^[a-z]:[\\/]/i : /^\/[^/]/;
const validPath = executable && localAbsolutePath.test(executable) && !/[\u0000-\u001f]/u.test(executable);
const validFirefox = family === 'firefox' && ids.length === 0;
const pinnedId = readFileSync(new URL(
  '../../browser-extension/manifests/chromium-id.txt', import.meta.url,
), 'utf8').trim();
const chromiumId = ids[0] ?? pinnedId;
const validChromium = ['chromium', 'chrome', 'edge', 'yandex'].includes(family)
  && ids.length <= 1 && /^[a-p]{32}$/u.test(chromiumId);

if (!validPath || !(validFirefox || validChromium)) {
  process.stderr.write('Usage: node manifest.mjs firefox <absolute-host-path>\n'
    + '       node manifest.mjs <chrome|edge|chromium|yandex> <absolute-host-path> [chromium-extension-id]\n');
  process.exitCode = 1;
} else {
  let allowed;
  if (validFirefox) {
    const extension = JSON.parse(readFileSync(new URL(
      '../../browser-extension/manifests/firefox.json', import.meta.url,
    ), 'utf8'));
    allowed = { allowed_extensions: [extension.browser_specific_settings.gecko.id] };
  } else {
    allowed = { allowed_origins: ['chrome-extension://' + chromiumId + '/'] };
  }
  const descriptor = {
    name: process.platform === 'win32' && validChromium
      ? 'netrulerouter.chromium.v1' : 'netrulerouter',
    description: 'NetRuleRouter browser diagnostic host',
    path: executable,
    type: 'stdio',
    ...allowed,
  };
  process.stdout.write(JSON.stringify(descriptor, null, 2) + '\n');
}
