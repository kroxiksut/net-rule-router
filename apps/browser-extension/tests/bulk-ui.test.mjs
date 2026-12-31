import assert from 'node:assert/strict';
import test from 'node:test';

test('a bulk preview excludes NRR-only hosts and refuses stale or denied resumes without losing the selection', async t => {
  const nodes = new Map();
  function element() {
    return {
      hidden: true, checked: false, value: '', dataset: {}, children: [], events: {},
      setAttribute() {}, focus() {}, scrollIntoView() {},
      append(...values) { this.children.push(...values); },
      replaceChildren() { this.children = []; },
      addEventListener(type, fn) { this.events[type] = fn; },
    };
  }
  const byId = id => {
    if (!nodes.has(id)) nodes.set(id, element());
    return nodes.get(id);
  };
  globalThis.document = { getElementById: byId, createElement: element };
  globalThis.browser = {
    i18n: { getMessage: key => key, getUILanguage: () => 'en' },
    permissions: { contains: async scope => scope.origins[0] === '*://allowed.test/*' },
  };
  t.after(() => {
    delete globalThis.browser;
    delete globalThis.document;
  });
  const { setupNamedProfiles } = await import('../src/ui/named-profiles.js');
  const state = {
    revision: 1, profiles: [{ host: 'active.test', languageMode: 'system' }],
    pausedProfiles: ['allowed.test', 'paused.test'].map(host => ({
      host, languageMode: 'manual', language: 'ja', includeSubdomains: host === 'paused.test',
    })),
    namedProfiles: [{ id: 'my', name: 'Local', languageMode: 'system' }],
  };
  const writes = [];
  const grants = [];
  let allowed = false;
  const manager = setupNamedProfiles({
    state: () => state, busy: () => false, setBusy() {},
    requestSites: async origins => { grants.push(origins); return allowed; },
    finishMutation: async (message, key, revision) => writes.push({ message, revision }),
  });
  manager.render();
  for (const host of ['from-nrr.test', 'active.test', 'allowed.test', 'paused.test']) {
    const row = element();
    manager.selectHost(row, host);
    const [box] = row.children;
    box.checked = true;
    box.events.change();
  }
  byId('bulk-resume').events.click();
  const submit = () => byId('bulk-form').events.submit({ preventDefault() {} });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(byId('bulk-preview').children.length, 2);
  assert.deepEqual(grants, []);
  await submit();
  assert.deepEqual(grants, [['*://*.paused.test/*']]);
  assert.deepEqual(writes, []);
  assert.equal(byId('bulk-form').hidden, false);
  state.revision++;
  allowed = true;
  await submit();
  assert.deepEqual(writes, []);
  assert.equal(grants.length, 1);
  byId('bulk-cancel').events.click();
  byId('bulk-delete').events.click();
  assert.equal(byId('bulk-preview').children.length, 3);
  await submit();
  assert.deepEqual(writes, [{ message: { type: 'bulkSiteProfiles', action: 'delete',
    hosts: ['active.test', 'allowed.test', 'paused.test'] }, revision: 2 }]);
  assert.equal(grants.length, 1);
});
