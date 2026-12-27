import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

test('a stale Firefox manifest cannot ship under the current package version', async () => {
  const root = new URL('../', import.meta.url);
  const dir = await mkdtemp(join(tmpdir(), 'nrr-version-'));
  try {
    for (const folder of ['scripts', 'src', 'manifests']) {
      await cp(new URL(folder, root), join(dir, folder), { recursive: true });
    }
    await cp(new URL('package.json', root), join(dir, 'package.json'));
    const firefox = join(dir, 'manifests', 'firefox.json');
    const manifest = JSON.parse(await readFile(firefox, 'utf8'));
    manifest.version = '1.0.65535.12';
    await writeFile(firefox, JSON.stringify(manifest));
    // Never start Cargo for an inconsistent package.
    const bin = join(dir, 'empty-bin');
    await mkdir(bin);
    assert.throws(() => execFileSync(process.execPath, ['scripts/build.mjs'], {
      cwd: dir, env: { ...process.env, PATH: bin }, stdio: 'pipe', timeout: 10000,
    }), /firefox manifest version does not match package\.json/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
