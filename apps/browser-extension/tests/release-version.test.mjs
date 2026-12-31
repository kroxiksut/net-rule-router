import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

async function rejectsBeforeBuild(relative, change, error) {
  const root = new URL('../', import.meta.url);
  const dir = await mkdtemp(join(tmpdir(), 'nrr-version-'));
  try {
    for (const folder of ['scripts', 'src', 'manifests']) {
      await cp(new URL(folder, root), join(dir, folder), { recursive: true });
    }
    await cp(new URL('package.json', root), join(dir, 'package.json'));
    const path = join(dir, relative);
    const data = JSON.parse(await readFile(path, 'utf8'));
    change(data);
    await writeFile(path, JSON.stringify(data));
    // Never start Cargo for an inconsistent package.
    const bin = join(dir, 'empty-bin');
    await mkdir(bin);
    assert.throws(() => execFileSync(process.execPath, ['scripts/build.mjs'], {
      cwd: dir, env: { ...process.env, PATH: bin }, stdio: 'pipe', timeout: 10000,
    }), error);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('a stale Firefox manifest cannot ship under the current package version', () =>
  rejectsBeforeBuild('manifests/firefox.json', manifest => {
    manifest.version = '1.0.65535.12';
  }, /firefox manifest version does not match package\.json/i));

test('an absent toolbar icon cannot leave the popup without a usable action', () =>
  rejectsBeforeBuild('manifests/chromium.json', manifest => {
    manifest.action.default_icon['32'] = 'icons/absent.png';
  }, /chromium.*icon.*32/i));

test('a manifest cannot use the wrong icon size for the extensions list', () =>
  rejectsBeforeBuild('manifests/firefox.json', manifest => {
    manifest.icons['48'] = 'icons/icon-16.png';
  }, /firefox.*icon.*48/i));

test('a translation cannot lose the time at which a temporary exception ends', () =>
  rejectsBeforeBuild('src/_locales/ru/messages.json', messages => {
    messages.temporary_site_until.message = 'Срок действия';
  }, /ru.*placeholder.*temporary_site_until/i));

test('a translated expiry message must still refer to the correct argument', () =>
  rejectsBeforeBuild('src/_locales/ru/messages.json', messages => {
    messages.temporary_site_until.placeholders.time.content = '$2';
  }, /ru.*placeholder.*temporary_site_until/i));
