import { leaseFile, registerRegionalZone } from './regional-timezone.js';

// An allFrames URL match alone would include a selected site embedded by a
// different top-level site. Require an unbroken chain of same-origin web pages.
// This function is also serialized into the packaged expiry scripts.
export function eligibleDocument(extended) {
  if (!['https:', 'http:'].includes(location.protocol)) return false;
  if (window === window.top) return window.origin !== 'null';
  if (!extended) return false;
  try {
    let frame = window;
    for (let depth = 0; depth < 64; depth++) {
      if (frame.origin !== location.origin || frame.location.origin !== location.origin
          || !['https:', 'http:'].includes(frame.location.protocol)) return false;
      if (frame === window.top) return true;
      frame = frame.parent;
    }
  } catch { /* Cross-origin and opaque ancestors are out of scope. */ }
  return false;
}

// Keep the clock and the native Date implementation. Extended formatting
// affects only the locale-sensitive presentation methods after a separate opt-in.
export function scopedIntlTimezone(timezone, extended = false, eligible = eligibleDocument) {
  if (!eligible(extended)) return;
  const original = Intl.DateTimeFormat;
  const argsWithTimezone = args => {
    const options = args[1];
    if (options === null) return args;
    if (options === undefined) return [args[0], { __proto__: null, timeZone: timezone }];
    // Let the native formatter access options in its own order, once, with
    // the original receiver even for inherited getters and frozen objects.
    const source = Object(options);
    const view = new Proxy(Object.create(null), {
      get(_target, key) {
        const value = Reflect.get(source, key);
        return key === 'timeZone' && value === undefined ? timezone : value;
      },
    });
    return [args[0], view];
  };
  Intl.DateTimeFormat = new Proxy(original, {
    apply(target, receiver, args) {
      return Reflect.apply(target, receiver, argsWithTimezone(args));
    },
    construct(target, args, newTarget) {
      return Reflect.construct(target, argsWithTimezone(args), newTarget);
    },
  });
  if (extended) {
    for (const method of ['toLocaleString', 'toLocaleDateString', 'toLocaleTimeString']) {
      Date.prototype[method] = new Proxy(Date.prototype[method], {
        apply(target, receiver, args) {
          return Reflect.apply(target, receiver, argsWithTimezone(args));
        },
      });
    }
  }
}

// No module scope is available to a script executed in the page world.
export const timezoneSource = `((zone,extended) => (${scopedIntlTimezone.toString()})(zone,extended,${eligibleDocument.toString()}))`;

export function normalizeTimezone(value) {
  if (typeof value !== 'string' || value.length > 127
      || !/^[A-Za-z][A-Za-z0-9_+./-]*$/u.test(value)) throw new Error('invalid_timezone');
  try {
    return new Intl.DateTimeFormat('en', { timeZone: value }).resolvedOptions().timeZone;
  } catch {
    throw new Error('invalid_timezone');
  }
}

export function hasTimezoneOverride(profile) {
  return Boolean(profile?.timezone || profile?.timezoneMode === 'system');
}

export function timezoneFields({ timezone, timezoneMode, extendedTimezone }) {
  if (extendedTimezone !== undefined && typeof extendedTimezone !== 'boolean') throw new Error('invalid_request');
  if (timezoneMode !== undefined) {
    if (timezoneMode !== 'system' || timezone != null || extendedTimezone) throw new Error('invalid_request');
    return { timezoneMode };
  }
  if (timezone == null) {
    if (extendedTimezone) throw new Error('invalid_request');
    return {};
  }
  return { timezone: normalizeTimezone(timezone), ...(extendedTimezone && { extendedTimezone: true }) };
}

export function usesPackagedTimezones(api) {
  return api.runtime?.getManifest?.().permissions?.includes('scripting') === true;
}

export function timezoneFile(zone, extended = false) {
  if (!/^[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+)*$/u.test(zone)) throw new Error('invalid_timezone');
  return (extended ? 'extended/' : '') + 'timezones/' + zone.replaceAll('/', '--') + '.js';
}

export function timezoneScripts(api) {
  const scripting = api.scripting;
  if (!scripting?.registerContentScripts || !scripting.updateContentScripts
      || !scripting.unregisterContentScripts || !scripting.getRegisteredContentScripts) return null;
  return {
    getScripts: () => scripting.getRegisteredContentScripts(),
    register: entries => scripting.registerContentScripts(entries),
    update: entries => scripting.updateContentScripts(entries),
    unregister: filter => scripting.unregisterContentScripts(filter),
  };
}

export async function regionalTimezone(api, plan) {
  const scripts = timezoneScripts(api);
  if (!scripts && !usesPackagedTimezones(api)) return false;
  let registered;
  try {
    registered = await scripts.getScripts();
  } catch { throw new Error('timezone_registration_failed'); }
  let timezone;
  if (plan?.timezone) {
    try { timezone = normalizeTimezone(plan.timezone); } catch { /* Older browser timezone database. */ }
  }
  return registerRegionalZone(scripts, registered, plan, timezone && timezoneFile(timezone, plan.extendedTimezone),
    path => checkPackageFile(api, path));
}

const siteMatch = host => `*://${host}/*`;

async function timezoneScriptId(host) {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(host));
  return 'nrr-timezone-' + Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
}

function siteFiles(timezone, extended, expiresAt) {
  const file = timezoneFile(timezone, extended);
  if (expiresAt === undefined) return [file];
  if (extended || !Number.isSafeInteger(expiresAt) || expiresAt < 0 || expiresAt >= 1e13) throw new Error('invalid_request');
  const digits = [...String(expiresAt).padStart(13, '0')].map((digit, position) => leaseFile(position, digit));
  return [...digits, 'temporary/' + file];
}

function timezoneScript(id, host, timezone, extended = false, expiresAt) {
  return {
    id, matches: [siteMatch(host)], allFrames: extended, world: 'MAIN', runAt: 'document_start',
    persistAcrossSessions: expiresAt === undefined,
    js: siteFiles(timezone, extended, expiresAt),
  };
}

function sameTimezoneScript(current, expected) {
  return current?.matches?.length === 1 && current.matches[0] === expected.matches[0]
    && Boolean(current.allFrames) === expected.allFrames && !current.matchOriginAsFallback
    && current.world === expected.world && current.runAt === expected.runAt
    && !current.excludeMatches?.length && (current.persistAcrossSessions !== false) === expected.persistAcrossSessions
    && current.js?.length === expected.js.length && expected.js.every((file, i) => file === current.js[i]);
}

async function findTimezoneScripts(api) {
  const scripts = timezoneScripts(api);
  const unavailable = 'timezone_packaged_unavailable';
  if (!scripts) throw new Error(unavailable);
  try {
    const registered = await scripts.getScripts();
    return { scripts, registered };
  } catch {
    throw new Error(unavailable);
  }
}

async function sitePermission(api, host) {
  return api.permissions.contains({ origins: [siteMatch(host)] });
}

// Firefox can accept a registration even if the named file is absent.
const verifiedFiles = new Set();
async function checkPackageFile(api, path) {
  const url = api.runtime.getURL(path);
  if (verifiedFiles.has(url)) return;
  try {
    const result = await fetch(url);
    if (result.ok && (await result.text()).trim()) {
      verifiedFiles.add(url);
      return;
    }
  } catch { /* Missing extension resource. */ }
  throw new Error('timezone_file_unavailable');
}

const checkTimezoneFile = (api, zone, extended) => checkPackageFile(api, timezoneFile(zone, extended));

export async function inspectTimezoneImport(api, profiles) {
  await findTimezoneScripts(api);
  const missing = await Promise.all(profiles.map(async ({ host, timezone, extendedTimezone }) => {
    try { await checkTimezoneFile(api, timezone, extendedTimezone === true); return null; }
    catch { return host; }
  }));
  return missing.filter(Boolean);
}

export async function checkSiteTimezonePermission(api, host, timezone, extended, expiresAt) {
  await findTimezoneScripts(api);
  if (!await sitePermission(api, host)) throw new Error('permission_required');
  await Promise.all(siteFiles(timezone, extended, expiresAt).map(file => checkPackageFile(api, file)));
}

export async function siteTimezoneStatus(api, profiles) {
  let registrations;
  try {
    const { registered } = await findTimezoneScripts(api);
    registrations = new Map(registered.map(script => [script.id, script]));
  } catch {
    return { available: false, registeredHosts: [], siteOnly: true };
  }
  const matches = await Promise.all(profiles.filter(profile => profile.timezone).map(async ({ host, timezone, extendedTimezone, expiresAt }) => {
    const id = await timezoneScriptId(host);
    const expected = timezoneScript(id, host, timezone, extendedTimezone, expiresAt);
    try {
      if (!sameTimezoneScript(registrations.get(id), expected) || !await sitePermission(api, host)) return null;
      await Promise.all(expected.js.map(file => checkPackageFile(api, file)));
      return host;
    }
    catch { return null; }
  }));
  const system = profiles.filter(profile => profile.timezoneMode === 'system');
  const regional = [...registrations.values()].filter(script => script.id.startsWith('nrr-regional-timezone-'));
  const systemHosts = await Promise.all(system.map(async ({ host }) =>
    !registrations.has(await timezoneScriptId(host)) && regional.every(script => script.excludeMatches?.includes(siteMatch(host)))
      ? host : null));
  return { available: true, registeredHosts: matches.filter(Boolean),
    ...(system.length && { systemHosts: systemHosts.filter(Boolean) }) };
}

export async function siteTimezoneEditor(api) {
  const { scripts, registered } = await findTimezoneScripts(api);
  const owned = new Map(registered.filter(script => script.id.startsWith('nrr-timezone-'))
    .map(script => [script.id, script]));
  const readBack = async id => (await scripts.getScripts()).find(script => script.id === id);
  async function remove(id) {
    await scripts.unregister({ ids: [id] });
    if (await readBack(id)) throw new Error('timezone_registration_failed');
    owned.delete(id);
  }
  return async (host, value, extended = false, expiresAt) => {
    const id = await timezoneScriptId(host);
    const current = owned.get(id);
    if (value === null) {
      if (current) await remove(id);
      return;
    }
    const timezone = normalizeTimezone(value);
    if (!current && owned.size >= 100) throw new Error('too_many_profiles');
    if (!await sitePermission(api, host)) {
      if (current) await remove(id);
      throw new Error('permission_required');
    }
    const script = timezoneScript(id, host, timezone, extended, expiresAt);
    // Narrowing is a revocation. A failed replacement must not leave the
    // previous persistent frame registration running on future navigations.
    // Chromium may retain the prior lifetime on update. Recreate on a
    // switch between permanent and temporary rules and verify readback.
    if (current && ((current.allFrames && !script.allFrames)
        || (current.persistAcrossSessions !== false) !== script.persistAcrossSessions)) await remove(id);
    await Promise.all(script.js.map(file => checkPackageFile(api, file)));
    if (sameTimezoneScript(current, script)) return;
    if (owned.has(id)) await scripts.update([script]);
    else await scripts.register([script]);
    const actual = await readBack(id);
    if (!sameTimezoneScript(actual, script)) {
      if (actual) await remove(id);
      throw new Error('timezone_registration_failed');
    }
    owned.set(id, script);
  };
}

export async function siteTimezone(api, host, value) {
  const edit = await siteTimezoneEditor(api);
  await edit(host, value);
}
