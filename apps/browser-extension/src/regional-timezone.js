import { regionalSelectors } from './regional-profile.js';

const prefix = 'nrr-regional-timezone-';
const owned = script => script.id.startsWith(prefix);
export const MAX_ZONE_AGE = 70000;

// Scripting accepts file paths only. Ten ordered, position-specific files
// carry an absolute expiry in seconds, even if the background is asleep.
export function leaseFile(position, digit) {
  return `regional/expiry-${position}-${digit}.js`;
}

export function appendExpiryDigit(position, digit) {
  const key = Symbol.for('netrulerouter.timezone.expiry');
  if (position === 0) {
    Object.defineProperty(globalThis, key, { value: { count: 0, seconds: 0 }, configurable: true });
  }
  const lease = globalThis[key];
  if (lease?.count !== position) return;
  lease.seconds = lease.seconds * 10 + digit;
  lease.count++;
}

export function applyBeforeExpiry(apply, timezone, maxAge, extended = false) {
  const key = Symbol.for('netrulerouter.timezone.expiry');
  const lease = globalThis[key];
  delete globalThis[key];
  if (lease?.count !== 10 || location.hostname.endsWith('.')) return;
  const remaining = lease.seconds * 1000 - Date.now();
  if (remaining > 0 && remaining <= maxAge) apply(location.hostname.toLowerCase(), timezone, null, extended);
}

const pattern = rule => `*://${rule.kind === 'suffix' ? '*.' : ''}${rule.host}/*`;

// An exact rule always outranks a suffix. Subtract higher tiers from lower
// ones so no page depends on execution order between registrations.
function groupsFor(assignments, exceptions) {
  const groups = [];
  const excluded = new Set(exceptions);
  const levels = new Map();
  for (const rule of regionalSelectors(assignments)) {
    const level = rule.kind === 'exact' ? 1000 : rule.priority;
    if (!levels.has(level)) levels.set(level, []);
    levels.get(level).push(rule);
  }
  function add(level, matches) {
    if (matches.length) groups.push({ id: prefix + level, matches, excludeMatches: [...excluded] });
  }
  for (const [level, rules] of [...levels].sort(([a], [b]) => b - a)) {
    add(level, rules.filter(rule => rule.role === 'secondary').map(pattern));
    for (const rule of rules) excluded.add(pattern(rule));
  }
  if (assignments.defaultRoute === 'secondary' && !assignments.exactOnly) add(0, ['*://*/*']);
  return groups;
}

function samePatterns(actual = [], expected) {
  const patterns = new Set(actual);
  return patterns.size === expected.length && expected.every(item => patterns.has(item));
}

function sameScope(actual, expected) {
  return actual && actual.world === 'MAIN' && actual.runAt === 'document_start'
    && Boolean(actual.allFrames) === expected.allFrames && !actual.matchOriginAsFallback && actual.persistAcrossSessions === false
    && samePatterns(actual.matches, expected.matches)
    && samePatterns(actual.excludeMatches, expected.excludeMatches);
}

function sameScript(actual, expected) {
  return sameScope(actual, expected) && actual.js?.length === expected.js.length
    && expected.js.every((path, index) => actual.js[index] === path);
}

async function remove(scripts, registrations) {
  const ids = registrations.filter(owned).map(script => script.id);
  if (!ids.length) return;
  try {
    await scripts.unregister({ ids });
    if (!(await scripts.getScripts()).some(owned)) return;
  } catch { /* A rejected removal or readback cannot confirm revocation. */ }
  throw new Error('timezone_registration_failed');
}

export async function registerRegionalZone(scripts, registrations, plan, file, checkFile) {
  const current = new Map(registrations.filter(owned).map(script => [script.id, script]));
  const until = Math.floor((plan?.until ?? Date.now() + MAX_ZONE_AGE) / 1000);
  const expiry = String(until).padStart(10, '0');
  const remaining = until * 1000 - Date.now();
  if (!file || !/^\d{10}$/u.test(expiry) || remaining <= 0 || remaining > MAX_ZONE_AGE) {
    await remove(scripts, registrations);
    return false;
  }
  const exceptions = registrations.filter(script => script.id.startsWith('nrr-timezone-'))
    .flatMap(script => script.matches ?? []);
  for (const host of plan.exceptions ?? []) exceptions.push(`*://${host}/*`);
  const js = [...expiry].map((digit, position) => leaseFile(position, digit));
  js.push('regional/' + file);
  const desired = groupsFor(plan.assignments, exceptions).map(scope => ({
    ...scope, js, allFrames: plan.extendedTimezone === true, world: 'MAIN', runAt: 'document_start', persistAcrossSessions: false,
  }));
  if (!desired.length) {
    await remove(scripts, registrations);
    return false;
  }
  try {
    await Promise.all(js.map(checkFile));
    if (desired.length === current.size && desired.every(item => sameScope(current.get(item.id), item))) {
      if (desired.every(item => sameScript(current.get(item.id), item))) return true;
      await scripts.update(desired);
    } else {
      await remove(scripts, registrations);
      await scripts.register(desired);
    }
    const saved = new Map((await scripts.getScripts()).filter(owned).map(script => [script.id, script]));
    if (saved.size !== desired.length || !desired.every(item => sameScript(saved.get(item.id), item))) {
      throw new Error('timezone_registration_failed');
    }
    return true;
  } catch (error) {
    try { await remove(scripts, await scripts.getScripts()); }
    catch { throw new Error('timezone_registration_failed'); }
    throw error;
  }
}
