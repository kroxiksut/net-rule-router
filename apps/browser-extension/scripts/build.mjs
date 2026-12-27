import { cp, mkdir, readFile, writeFile, readdir } from 'node:fs/promises';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { eligibleDocument, timezoneSource, timezoneFile } from '../src/site-timezone.js';
import { appendExpiryDigit, applyBeforeExpiry, leaseFile, MAX_ZONE_AGE } from '../src/regional-timezone.js';

// Browser and build-time ICU may choose different canonical names for one zone.
const zones = new Set([
  ...Intl.supportedValuesOf('timeZone'), 'UTC', 'Etc/UTC', 'Etc/GMT', 'GMT',
  'Africa/Asmara', 'Africa/Asmera', 'America/Atikokan', 'America/Coral_Harbour',
  'America/Indiana/Indianapolis', 'America/Indianapolis', 'America/Kentucky/Louisville', 'America/Louisville',
  ...['Buenos_Aires', 'Catamarca', 'Cordoba', 'Jujuy', 'Mendoza'].flatMap(city =>
    ['America/' + city, 'America/Argentina/' + city]),
  'Europe/Kiev', 'Europe/Kyiv', 'Asia/Calcutta', 'Asia/Kolkata', 'America/Godthab',
  'America/Nuuk', 'America/Coyhaique', 'Asia/Katmandu', 'Asia/Kathmandu',
  'Asia/Rangoon', 'Asia/Yangon', 'Pacific/Truk', 'Pacific/Chuuk', 'Pacific/Ponape',
  'Pacific/Pohnpei', 'Pacific/Enderbury', 'Pacific/Kanton', 'Atlantic/Faeroe',
  'Atlantic/Faroe', 'Asia/Saigon', 'Asia/Ho_Chi_Minh',
]);
for (let offset = -14; offset <= 12; offset++) zones.add('Etc/GMT' + (offset > 0 ? '+' : '') + offset);
async function writeTimezones(output) {
  await mkdir(join(output, 'regional'), { recursive: true });
  const eligible = `(${eligibleDocument.toString()})(true)`;
  for (let position = 0; position < 10; position++) {
    for (let digit = 0; digit < 10; digit++) {
      const body = `if (${eligible}) (${appendExpiryDigit.toString()})(${position}, ${digit});\n`;
      await writeFile(join(output, leaseFile(position, digit)), body);
    }
  }
  for (const extended of [false, true]) {
    const subdir = dirname(timezoneFile('UTC', extended));
    await mkdir(join(output, subdir), { recursive: true });
    await mkdir(join(output, 'regional', subdir), { recursive: true });
    for (const zone of zones) {
      const file = timezoneFile(zone, extended);
      const body = `${timezoneSource}(location.hostname.toLowerCase().replace(/\\.$/u, ''), ${JSON.stringify(zone)}, null, ${extended});\n`;
      await writeFile(join(output, file), body);
      const regional = `if (${eligible}) (${applyBeforeExpiry.toString()})(${timezoneSource}, ${JSON.stringify(zone)}, ${MAX_ZONE_AGE}, ${extended});\n`;
      await writeFile(join(output, 'regional', file), regional);
    }
  }
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repo = resolve(root, '../..');
const chromium = JSON.parse(await readFile(join(root, 'manifests/chromium.json'), 'utf8'));
const firefox = JSON.parse(await readFile(join(root, 'manifests/firefox.json'), 'utf8'));
const { version } = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
for (const [family, manifest] of Object.entries({ chromium, firefox })) {
  if (!version || manifest.version !== version) {
    throw new Error(`${family} manifest version does not match package.json`);
  }
}
const pinnedId = (await readFile(join(root, 'manifests/chromium-id.txt'), 'utf8')).trim();
const extensionId = createHash('sha256').update(Buffer.from(chromium.key, 'base64')).digest('hex')
  .slice(0, 32).replace(/[0-9a-f]/gu, digit => String.fromCharCode(97 + Number.parseInt(digit, 16)));
if (extensionId !== pinnedId) throw new Error('Chromium manifest key does not match chromium-id.txt');
execFileSync('cargo', ['build', '--manifest-path', join(root, 'policy/Cargo.toml'), '--target-dir', join(root, 'policy/target'), '--target', 'wasm32-unknown-unknown', '--release', '--locked'], { stdio: 'inherit', cwd: root });
const source = join(root, 'src');
const locales = await readdir(join(source, '_locales'));
const catalogs = await Promise.all(locales.map(async locale => JSON.parse(await readFile(join(source, '_locales', locale, 'messages.json'), 'utf8'))));
const canonical = Object.keys(catalogs[locales.indexOf('en')]).sort().join('\n');
for (const catalog of catalogs) {
  if (Object.keys(catalog).sort().join('\n') !== canonical) throw new Error('Locale keys differ');
}
for (const browser of ['chromium', 'firefox']) {
  const output = join(root, 'dist', browser);
  await writeTimezones(output);
  await mkdir(join(output, 'icons'), { recursive: true });
  for (const name of ['LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE.md']) await cp(join(root, name), join(output, name));
  await cp(join(source, 'ui'), join(output, 'ui'), { recursive: true });
  await cp(join(source, '_locales'), join(output, '_locales'), { recursive: true });
  for (const name of ['background.js', 'controller.js', 'native-connection.js', 'regional-profile.js', 'regional-timezone.js', 'site-region.js', 'site-timezone.js']) await cp(join(source, name), join(output, name));
  await cp(join(root, 'policy/target/wasm32-unknown-unknown/release/nrr_browser_policy.wasm'), join(output, 'policy.wasm'));
  for (const size of [16, 24, 32, 48, 64, 128]) {
    const name = `icon-${size}.png`;
    const icon = await readFile(join(repo, 'assets/icons/app', name));
    if (icon.length < 24 || icon.readUInt32BE(16) !== size || icon.readUInt32BE(20) !== size) throw new Error(`Invalid icon ${name}`);
    await writeFile(join(output, 'icons', name), icon);
  }
  const manifestPath = join(root, 'manifests', `${browser}.json`);
  await cp(manifestPath, join(output, 'manifest.json'));
  console.log(output);
}
