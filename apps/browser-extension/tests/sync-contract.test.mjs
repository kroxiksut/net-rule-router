// SPDX-License-Identifier: MIT OR Apache-2.0
// The v1 proposal runs on synthetic data only. It must not be a browser endpoint.
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { parseSiteExceptions, exportSiteExceptions } from '../src/profile-transfer.js';

const examples = JSON.parse(await readFile(new URL('./sync-v1/examples.json', import.meta.url)));

test('a participant can preview a bounded site copy without leaking local-only settings or grants', () => {
  for (const { local, copy } of examples.copies) {
    const [actual] = parseSiteExceptions(exportSiteExceptions([local]));
    assert.deepEqual(actual, copy);
  }
});

for (const example of examples.operations) {
  test('sync proposal: ' + example.name, async () => {
    const { evaluate } = await import('./sync-v1/reference.mjs');
    let state = structuredClone(examples.start);
    for (const [index, step] of example.steps.entries()) {
      const request = { ...examples.request, ...step.request };
      const context = { ...examples.context, ...step.context };
      const before = structuredClone(state);
      const { result, next } = evaluate(state, context, request);
      assert.deepEqual(state, before, 'a preview or a failure cannot mutate the current record');
      assert.deepEqual(result, step.result, 'reply at step ' + (index + 1));
      if (step.fields) {
        assert.deepEqual(next.fields, step.fields);
        assert.equal(next.revision, before.revision + 1);
      } else {
        assert.deepEqual(next, before);
      }
      state = next;
    }
  });
}
