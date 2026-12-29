import { regionalSelectors } from './regional-profile.js';
import { registerRegionalZone, MAX_ZONE_AGE } from './regional-timezone.js';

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
export function scopedIntlTimezone(host, timezone, regional, extended = false, eligible = eligibleDocument) {
  const hostname = location.hostname.toLowerCase().replace(/\.$/u, '');
  if (!eligible(extended)) return;
  if (regional) {
    if (Date.now() >= regional.until || regional.exceptions.includes(hostname)) return;
    const winner = regional.selectors.find(rule => hostname === rule.host
      || (rule.kind === 'suffix' && hostname.endsWith(`.${rule.host}`)));
    if ((winner?.role ?? regional.defaultRoute) !== 'secondary') return;
  } else if (hostname !== host) return;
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
export const timezoneSource = `((host,zone,regional,extended) => (${scopedIntlTimezone.toString()})(host,zone,regional,extended,${eligibleDocument.toString()}))`;

export function normalizeTimezone(value) {
  if (typeof value !== 'string' || value.length > 127
      || !/^[A-Za-z][A-Za-z0-9_+./-]*$/u.test(value)) throw new Error('invalid_timezone');
  try {
    return new Intl.DateTimeFormat('en', { timeZone: value }).resolvedOptions().timeZone;
  } catch {
    throw new Error('invalid_timezone');
  }
}

export function availableUserScripts(api) {
  try { return api.userScripts ?? null; }
  catch { return null; }
}

// Chrome and Edge keep their userScripts opt-in even when the API is disabled.
export function usesPackagedTimezones(api) {
  const permissions = api.runtime?.getManifest?.().permissions ?? [];
  return permissions.includes('scripting') && (!permissions.includes('userScripts')
    || /\bYaBrowser\//u.test(globalThis.navigator?.userAgent ?? ''));
}

export function timezoneFile(zone, extended = false) {
  if (!/^[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+)*$/u.test(zone)) throw new Error('invalid_timezone');
  return (extended ? 'extended/' : '') + 'timezones/' + zone.replaceAll('/', '--') + '.js';
}

export function timezoneScripts(api) {
  if (!usesPackagedTimezones(api)) return availableUserScripts(api);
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
  const packaged = usesPackagedTimezones(api);
  if (!scripts && !packaged) return false;
  let registered;
  try {
    registered = await scripts.getScripts();
  } catch {
    if (packaged) throw new Error('timezone_registration_failed');
    return false;
  }
  const id = 'nrr-regional-timezone';
  const exists = registered.some(script => script.id === id);
  let timezone;
  if (plan?.timezone) {
    try { timezone = normalizeTimezone(plan.timezone); } catch { /* Older browser timezone database. */ }
  }
  if (packaged) {
    return registerRegionalZone(scripts, registered, plan, timezone && timezoneFile(timezone, plan.extendedTimezone),
      path => checkPackageFile(api, path));
  }
  if (!timezone) {
    if (exists) await scripts.unregister({ ids: [id] });
    return false;
  }
  const selectors = regionalSelectors(plan.assignments).sort((a, b) => b.priority - a.priority);
  if (plan.assignments.defaultRoute !== 'secondary' && !selectors.some(rule => rule.role === 'secondary')) {
    if (exists) await scripts.unregister({ ids: [id] });
    return false;
  }
  const matches = !plan.assignments.exactOnly && plan.assignments.defaultRoute === 'secondary' ? ['*://*/*']
    : selectors.filter(rule => rule.role === 'secondary')
      .map(rule => `*://${rule.kind === 'suffix' ? '*.' : ''}${rule.host}/*`);
  const exceptions = registered.filter(script => script.id.startsWith('nrr-timezone-'))
    .map(script => script.matches?.[0]?.slice(4, -2)).filter(Boolean);
  const config = { defaultRoute: plan.assignments.defaultRoute, selectors, exceptions, until: plan.until ?? Date.now() + MAX_ZONE_AGE };
  const script = {
    id, matches, allFrames: false, world: 'MAIN', runAt: 'document_start',
    js: [{ code: `${timezoneSource}(null, ${JSON.stringify(timezone)}, ${JSON.stringify(config)});` }],
  };
  if (exists) await scripts.update([script]);
  else await scripts.register([script]);
  return true;
}

const siteMatch = host => `*://${host}/*`;

async function timezoneScriptId(host) {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(host));
  return 'nrr-timezone-' + Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
}

function timezoneScript(id, host, timezone, packaged, extended = false) {
  return {
    id, matches: [siteMatch(host)], allFrames: packaged && extended, world: 'MAIN', runAt: 'document_start',
    js: packaged ? [timezoneFile(timezone, extended)]
      : [{ code: `${timezoneSource}(${JSON.stringify(host)}, ${JSON.stringify(timezone)});` }],
  };
}

function sameTimezoneScript(current, expected) {
  return current?.matches?.length === 1 && current.matches[0] === expected.matches[0]
    && Boolean(current.allFrames) === expected.allFrames && !current.matchOriginAsFallback
    && current.world === expected.world && current.runAt === expected.runAt
    && current.js?.length === 1 && (typeof expected.js[0] === 'string'
      ? current.js[0] === expected.js[0] : current.js[0]?.code === expected.js[0].code);
}

async function findTimezoneScripts(api) {
  const scripts = timezoneScripts(api);
  const unavailable = usesPackagedTimezones(api) ? 'timezone_packaged_unavailable' : 'timezone_permission_required';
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
  if (!usesPackagedTimezones(api)) return [];
  const missing = await Promise.all(profiles.map(async ({ host, timezone, extendedTimezone }) => {
    try { await checkTimezoneFile(api, timezone, extendedTimezone === true); return null; }
    catch { return host; }
  }));
  return missing.filter(Boolean);
}

export async function checkSiteTimezonePermission(api, host, timezone, extended) {
  await findTimezoneScripts(api);
  if (!await sitePermission(api, host)) throw new Error('permission_required');
  if (usesPackagedTimezones(api)) await checkTimezoneFile(api, timezone, extended);
}

export async function siteTimezoneStatus(api, profiles) {
  const packaged = usesPackagedTimezones(api);
  const scope = packaged ? { siteOnly: true } : {};
  let registrations;
  try {
    const { registered } = await findTimezoneScripts(api);
    registrations = new Map(registered.map(script => [script.id, script]));
  } catch {
    return { available: false, registeredHosts: [], ...scope };
  }
  const matches = await Promise.all(profiles.filter(profile => profile.timezone).map(async ({ host, timezone, extendedTimezone }) => {
    const id = await timezoneScriptId(host);
    const matches = sameTimezoneScript(registrations.get(id), timezoneScript(id, host, timezone, packaged, extendedTimezone));
    try {
      if (!matches || !await sitePermission(api, host)) return null;
      if (packaged) await checkTimezoneFile(api, timezone, extendedTimezone);
      return host;
    }
    catch { return null; }
  }));
  return { available: true, registeredHosts: matches.filter(Boolean) };
}

export async function siteTimezoneEditor(api) {
  const { scripts, registered } = await findTimezoneScripts(api);
  const packaged = usesPackagedTimezones(api);
  const owned = new Map(registered.filter(script => script.id.startsWith('nrr-timezone-'))
    .map(script => [script.id, script]));
  const readBack = async id => (await scripts.getScripts()).find(script => script.id === id);
  async function remove(id) {
    await scripts.unregister({ ids: [id] });
    if (packaged && await readBack(id)) throw new Error('timezone_registration_failed');
    owned.delete(id);
  }
  return async (host, value, extended = false) => {
    const id = await timezoneScriptId(host);
    const current = owned.get(id);
    if (value === null) {
      if (current) await remove(id);
      return;
    }
    const timezone = normalizeTimezone(value);
    if (!current && owned.size >= 100) throw new Error('too_many_profiles');
    if (!await sitePermission(api, host)) {
      if (packaged && current) await remove(id);
      throw new Error('permission_required');
    }
    const script = timezoneScript(id, host, timezone, packaged, extended);
    // Narrowing is a revocation. A failed replacement must not leave the
    // previous persistent frame registration running on future navigations.
    if (packaged && current?.allFrames && !script.allFrames) await remove(id);
    if (packaged) await checkTimezoneFile(api, timezone, extended);
    if (sameTimezoneScript(current, script)) return;
    if (owned.has(id)) await scripts.update([script]);
    else await scripts.register([script]);
    if (packaged) {
      const actual = await readBack(id);
      if (!sameTimezoneScript(actual, script)) {
        if (actual) await remove(id);
        throw new Error('timezone_registration_failed');
      }
    }
    owned.set(id, script);
  };
}

export async function siteTimezone(api, host, value) {
  const edit = await siteTimezoneEditor(api);
  await edit(host, value);
}
