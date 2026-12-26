import { regionalSelectors } from './regional-profile.js';

// Only the default of Intl.DateTimeFormat in the matching top-level document.
// Date's local-time methods, explicit Intl zones and workers are left alone.
export function scopedIntlTimezone(host, timezone, regional) {
  const hostname = location.hostname.toLowerCase().replace(/\.$/u, '');
  if (!['https:', 'http:'].includes(location.protocol) || window !== window.top) return;
  if (regional) {
    if (Date.now() >= regional.until || regional.exceptions.includes(hostname)) return;
    const winner = regional.selectors.find(rule => hostname === rule.host
      || (rule.kind === 'suffix' && hostname.endsWith(`.${rule.host}`)));
    if ((winner?.role ?? regional.defaultRoute) !== 'secondary') return;
  } else if (hostname !== host) return;
  const original = Intl.DateTimeFormat;
  const argsWithTimezone = args => {
    const options = args[1];
    if (options === null || options?.timeZone !== undefined) return args;
    const extended = Object.create(options === undefined ? null : Object(options));
    Object.defineProperty(extended, 'timeZone', { value: timezone });
    return [args[0], extended];
  };
  Intl.DateTimeFormat = new Proxy(original, {
    apply(target, receiver, args) {
      return Reflect.apply(target, receiver, argsWithTimezone(args));
    },
    construct(target, args, newTarget) {
      return Reflect.construct(target, argsWithTimezone(args), newTarget);
    },
  });
}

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

export async function regionalTimezone(api, plan) {
  const scripts = availableUserScripts(api);
  if (!scripts) return false;
  let registered;
  try {
    registered = await scripts.getScripts();
  } catch {
    return false;
  }
  const id = 'nrr-regional-timezone';
  const exists = registered.some(script => script.id === id);
  let timezone;
  if (plan?.timezone) {
    try { timezone = normalizeTimezone(plan.timezone); } catch { /* Older browser timezone database. */ }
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
  const config = { defaultRoute: plan.assignments.defaultRoute, selectors, exceptions, until: Date.now() + 70000 };
  const script = {
    id, matches, allFrames: false, world: 'MAIN', runAt: 'document_start',
    js: [{ code: `(${scopedIntlTimezone.toString()})(null, ${JSON.stringify(timezone)}, ${JSON.stringify(config)});` }],
  };
  if (exists) await scripts.update([script]);
  else await scripts.register([script]);
  return true;
}

export async function siteTimezone(api, host, value) {
  const scripts = availableUserScripts(api);
  if (!scripts) throw new Error('timezone_permission_required');
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(host));
  const id = 'nrr-timezone-' + Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
  let registered;
  try {
    registered = await scripts.getScripts();
  } catch {
    throw new Error('timezone_permission_required');
  }
  const owned = registered.filter(script => script.id.startsWith('nrr-timezone-'));
  const existing = owned.some(script => script.id === id);
  if (value === null) {
    if (existing) await scripts.unregister({ ids: [id] });
    return;
  }
  const timezone = normalizeTimezone(value);
  if (!existing && owned.length >= 100) throw new Error('too_many_profiles');
  const match = `*://${host}/*`;
  if (!await api.permissions.contains({ origins: [match] })) throw new Error('permission_required');
  const script = {
    id, matches: [match], allFrames: false, world: 'MAIN', runAt: 'document_start',
    js: [{ code: `(${scopedIntlTimezone.toString()})(${JSON.stringify(host)}, ${JSON.stringify(timezone)});` }],
  };
  if (existing) await scripts.update([script]);
  else await scripts.register([script]);
}
