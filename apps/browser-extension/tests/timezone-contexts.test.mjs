import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { siteTimezoneEditor } from '../src/site-timezone.js';

const host = 'calendar.example';
const origin = 'https://' + host;
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone === 'Asia/Tokyo' ? 'Europe/Paris' : 'Asia/Tokyo';

async function packaged(extended, selected = zone) {
  let script;
  const edit = await siteTimezoneEditor({
    runtime: { getManifest: () => ({ permissions: ['scripting'] }), getURL: path => 'data:text/plain,' + path },
    permissions: { contains: async () => true },
    scripting: {
      getRegisteredContentScripts: async () => script ? [script] : [],
      registerContentScripts: async entries => { [script] = entries; },
      updateContentScripts: async () => {}, unregisterContentScripts: async () => {},
    },
  });
  await edit(host, selected, extended);
  const code = await readFile(new URL('../dist/firefox/' + script.js[0], import.meta.url), 'utf8');
  const doc = (url, parent) => {
    const location = new URL(url);
    const frame = { location, origin: location.origin };
    frame.parent = parent ?? frame;
    frame.top = parent?.top ?? frame;
    return frame;
  };
  const top = doc(origin);
  const render = (frame = top) => {
    const context = vm.createContext({ window: frame, location: frame.location });
    vm.runInContext(code, context);
    return expression => vm.runInContext(expression, context);
  };
  return { render, top, doc, script };
}

test('a timeZone getter must not run twice or with a different receiver', async () => {
  const run = (await packaged(false)).render();
  const result = run(`(() => {
    let reads = 0;
    const options = Object.freeze({get timeZone() {
      if (++reads !== 1 || this !== options) throw Error('repeated or detached read');
      return 'UTC';
    }});
    return new Intl.DateTimeFormat('en',options).resolvedOptions().timeZone;
  })()`);
  assert.equal(result, 'UTC');
});

test('extended formatting follows DST and midnight without changing Date arithmetic or explicit zones', async () => {
  for (const selected of [zone, 'America/Toronto']) {
    const run = (await packaged(true, selected)).render();
    checkDates(run, selected);
  }
});

function checkDates(run, selected) {
  for (const iso of ['2026-03-08T06:59Z','2026-03-08T07:01Z','2026-11-01T05:59Z','2026-11-01T06:01Z','2026-01-15T02:00Z']) {
    const date = new Date(iso);
    for (const method of ['toLocaleString','toLocaleDateString','toLocaleTimeString']) {
      const call = `new Date('${iso}').${method}`;
      assert.equal(run(`${call}('en-GB')`), date[method]('en-GB', { timeZone: selected }));
      assert.equal(run(`${call}('en-GB', Object.freeze(Object.create({ timeZone:'UTC' })))`),
        date[method]('en-GB', { timeZone: 'UTC' }));
      assert.equal(run(`new Date(NaN).${method}('en', {get timeZone(){throw Error()}})`), 'Invalid Date');
      assert.throws(() => run(`Date.prototype.${method}.call({}, 'en', {get timeZone(){throw Error()}})`),
        { name: 'TypeError' });
    }
    for (const method of ['getTime','getHours','getTimezoneOffset','toString','toISOString']) {
      assert.equal(run(`new Date('${iso}').${method}()`), date[method]());
    }
  }
}

test('an embedded site cannot carry extended formatting into an unrelated page or through a foreign parent', async () => {
  const { render, top, doc, script } = await packaged(true);
  assert.equal(script.allFrames, true);
  const readZone = frame => render(frame)('Intl.DateTimeFormat().resolvedOptions().timeZone');
  assert.equal(readZone(doc(origin, doc(origin, top))), zone);
  for (const parent of [doc('https://other.example'), doc(origin + ':8443'), doc('http://' + host),
    doc('about:blank', top), doc('https://other.example', top), { get location() { throw Error('cross-origin'); }, top }]) {
    assert.equal(readZone(doc(origin, parent)), Intl.DateTimeFormat().resolvedOptions().timeZone);
  }
  const opaque = doc(origin, top);
  opaque.origin = 'null';
  assert.equal(readZone(opaque), Intl.DateTimeFormat().resolvedOptions().timeZone);
  const regular = await packaged(false);
  assert.equal(regular.script.allFrames, false);
  assert.equal(regular.render()('new Date(0).toLocaleString()'), new Date(0).toLocaleString());
});
