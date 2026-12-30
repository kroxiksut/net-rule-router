// Offline comparison of one Windows ICE interval with an independent STUN
// receiver. Clock domains differ: correlate by transaction, port and order.
import { readFile } from 'node:fs/promises';
import { isIPv4 } from 'node:net';
import { pathToFileURL } from 'node:url';

function check(ok, reason) {
  if (!ok) throw new Error(reason);
}

function unique(rows, reason) {
  check(rows.length === 1, reason);
  return rows[0];
}

function capture(peer, port) {
  const one = kind => unique(peer.filter(row => row.kind === kind), kind);
  const observer = one('observer');
  const bindings = peer.filter(row => row.kind === 'binding');
  const frames = peer.filter(row => row.kind === 'frame');
  check(one('ready').port === port && one('rollback').errors === 0 && peer.at(-1)?.kind === 'closed',
    'Wrong receiver or incomplete shutdown');
  check(observer.matched === true && observer.dropped === 0 && observer.captured === frames.length
    && observer.received === frames.length && frames.length === 2 * bindings.length, 'Incomplete capture');
  const requests = frames.filter(row => row.direction === 'request');
  check(requests.length === bindings.length, 'Missing request');
  for (const [i, binding] of bindings.entries()) {
    const same = row => row.port === binding.port && row.transaction === binding.transaction;
    check(/^[0-9a-f]{24}$/i.test(binding.transaction) && same(requests[i]), 'Request order mismatch');
    const pair = frames.filter(same);
    check(pair.length === 2 && pair[0].direction === 'request' && pair[1].direction === 'response',
      'Unmatched or ambiguous response');
  }
  return bindings;
}

function parseEvent(line) {
  const fields = line.trim().split(/\s+/);
  const [id, time, image, pid, source, port, dest, remote, proto, filterId, , , index] = fields;
  const at = Date.parse(time);
  check(fields.length === 13 && ['5156', '5157'].includes(id) && Number.isFinite(at)
    && /^\d+$/.test(filterId) && Number.isSafeInteger(Number(port)), 'Malformed WFP summary');
  return { id, at, image, pid: Number(pid), source, port: Number(port), dest, remote: Number(remote),
    proto, filterId, index: Number(index) };
}

export function verifyWindow(row, peer, lines, expected) {
  check(isIPv4(expected.source) && isIPv4(expected.destination) && expected.source !== expected.destination
    && Number.isInteger(expected.port) && expected.port > 0 && expected.port <= 65535
    && Number.isInteger(expected.index) && expected.index > 0, 'Invalid expected path');
  check(row.loaded === true && row.family === 4 && row.launcher_exit === 0 && row.state === 'RUNNING'
    && ['msedge.exe', 'chrome.exe'].includes(row.browser)
    && row.ice.complete === true && row.ice.gathering === true && row.ice.errors.length === 0,
  'Incomplete browser attempt');
  const { before, after, owner, ice } = row;
  check(before.sent <= before.end && before.end < after.sent && after.sent <= after.end
    && after.end - before.sent <= 75000, 'Invalid window');
  const bindings = capture(peer, expected.port);
  const events = lines.map(parseEvent);
  function match(port, start, end, image) {
    const e = unique(events.filter(item => item.port === port && item.at >= start && item.at <= end),
      'Missing or ambiguous WFP event');
    check(e.id === '5156' && e.image === image && e.source === expected.source && e.dest === expected.destination
      && e.remote === expected.port && e.proto === '17' && e.index === expected.index, 'Unexpected WFP decision or path');
    return e;
  }
  function marker(control) {
    match(control.port, control.sent, control.end, 'python.exe');
    return bindings.indexOf(unique(bindings.filter(b => b.transaction === control.id && b.port === control.port),
      'Unconfirmed positive control'));
  }
  const left = marker(before);
  const right = marker(after);
  check(right > left, 'Reversed controls');
  const observed = bindings.slice(left + 1, right);
  const browserEvents = events.filter(e => e.image === row.browser && e.at >= before.end && e.at <= after.sent);
  const base = { browser: row.browser, policyAttribution: 'unverified' };
  if (!observed.length) {
    check(!browserEvents.length && ice.srflx === 0 && ice.ports.length === 0,
      'No receiver match for browser evidence');
    return { ...base, observation: 'no-request-in-window' };
  }
  const port = unique(observed, 'Ambiguous STUN interval').port;
  check(ice.srflx === 1 && unique(ice.ports, 'Ambiguous ICE port') === port && owner?.port === port
    && owner.image === row.browser && owner.parent === owner.browser && owner.browserStart <= owner.created
    && [expected.source, '0.0.0.0', '::'].includes(owner.bind), 'Socket identity mismatch');
  const e = match(port, before.end, after.sent, row.browser);
  check(browserEvents.length === 1 && owner.pid === e.pid && owner.created <= e.at
    && owner.sample >= e.at && owner.sample <= after.end + 12000, 'Stale or ambiguous process');
  return { ...base, port, pid: e.pid, filterId: e.filterId, observation: 'allowed-on-expected-interface' };
}

async function load(path) {
  const data = await readFile(path);
  check(data.length <= 1024 * 1024, 'Oversized evidence');
  const lines = data.toString('utf8').trim().split(/\r?\n/);
  check(lines.length <= 1024 && lines.every(l => l.length <= 8192), 'Oversized row or count');
  return lines;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [source, destination, port, index, capturePath, eventPath, ...attempts] = process.argv.slice(2);
  check(attempts.length > 0 && attempts.length <= 32, 'Expected one or more browser logs');
  const peer = (await load(capturePath)).map(line => JSON.parse(line));
  const lines = await load(eventPath);
  check(/^query exit 0 length \d+$/.test(lines.shift()), 'WFP query failed');
  const results = [];
  for (const path of attempts) {
    for (const line of await load(path)) {
      results.push(verifyWindow(JSON.parse(line), peer, lines,
        { source, destination, port: Number(port), index: Number(index) }));
    }
  }
  console.log(JSON.stringify(results, null, 2));
}
