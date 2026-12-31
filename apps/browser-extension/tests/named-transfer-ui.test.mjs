import assert from 'node:assert/strict';
import test from 'node:test';

const tokyo = { name: 'Tokyo', languageMode: 'inherit', timezone: 'Asia/Tokyo' };
const local = { ...tokyo, id: 'existing', language: 'en', timezone: 'Europe/Paris' };
const profile = { name: 'Paris', languageMode: 'manual', language: 'fr' };
const file = profiles => new Blob([JSON.stringify({ format: 'nrr-regional-profiles', version: 1, profiles })]);

test('a late file read cannot replace the preview or import a conflicting profile without selection', async t => {
  const nodes = new Map();
  const calls = [];
  function element(tag) {
    return {
      tag, children: [], events: {}, dataset: {}, focus() {},
      append(...items) { this.children.push(...items); },
      replaceChildren() { this.children = []; },
      addEventListener(type, handler) { this.events[type] = handler; },
    };
  }
  function get(id) {
    if (!nodes.has(id)) nodes.set(id, element('div'));
    return nodes.get(id);
  }
  globalThis.document = { getElementById: get, createElement: element };
  globalThis.browser = {
    i18n: { getMessage: (key, value) => value ? key + ' ' + value : key, getUILanguage: () => 'en' },
    runtime: { sendMessage: async message => { calls.push(message); return { ok: true }; } },
  };
  t.after(() => { delete globalThis.document; delete globalThis.browser; });
  const { setupNamedTransfer } = await import('../src/ui/named-transfer.js');
  let busy = false;
  const snapshot = { namedProfiles: [local], revision: 3 };
  setupNamedTransfer({ state: () => snapshot, busy: () => busy, setBusy: value => { busy = value; }, refresh: async () => {} });
  const input = get('named-import-file');
  const rows = get('named-import-rows');
  const apply = get('named-import-apply');
  let resolve;
  input.files = [{ size: 30, arrayBuffer: () => new Promise(done => { resolve = done; }) }];
  const late = input.events.change();
  input.files = [file([tokyo, profile])];
  await input.events.change();
  resolve(await file([profile]).arrayBuffer());
  await late;
  assert.equal(calls.length, 0);
  assert.equal(rows.children.length, 2);
  const conflict = rows.children[0].children.at(-1);
  assert.match(conflict.children[1].textContent, /Tokyo \(2\)/u);
  assert.equal(conflict.children[0].checked, false);
  assert.equal(apply.disabled, false);
  await apply.events.click();
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].names, ['Paris']);
  assert.equal(calls[0].baseRevision, 3);
  assert.equal(calls[0].type, 'importNamedProfiles');
  assert.equal(calls[0].confirmed, true);
  assert.equal(rows.children.length, 0);
  assert.equal(busy, false);
  await input.events.change();
  snapshot.revision++;
  await apply.events.click();
  assert.equal(calls.length, 1);
  assert.equal(get('named-transfer-status').textContent, 'transfer_preview_outdated');
});
