import {
  checkSiteTimezonePermission, inspectTimezoneImport, normalizeTimezone, regionalTimezone,
  siteTimezoneEditor, siteTimezoneStatus, usesPackagedTimezones,
} from './site-timezone.js';
import { MAX_ZONE_AGE } from './regional-timezone.js';
import { regionalPlan, regionalLanguageRules, REGIONAL_RULE_ID } from './regional-profile.js';
import { exportSiteExceptions, MAX_SITE_PROFILES, parseSiteExceptions, previewSiteExceptions } from './profile-transfer.js';
import { normalizeHost, normalizeLanguage as language } from './profile-values.js';

export { normalizeHost } from './profile-values.js';

const STATE_KEY = 'profilesV1';
const MAX_PROFILES = MAX_SITE_PROFILES;
const inheritedProfile = host => ({ host, includeSubdomains: false, languageMode: 'inherit', language: 'en' });
const MODES = { inherit: 0, system: 1, manual: 2, route: 3 };
const WEBRTC_POLICIES = new Map([
  ['public', 'default_public_interface_only'],
  ['strict', 'disable_non_proxied_udp'],
]);
const RESOURCE_TYPES = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'media', 'websocket', 'other'];

function fail(code) {
  throw new Error(code);
}

function settings(value, site = false) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('invalid_request');
  const mode = value.languageMode;
  if (!Object.hasOwn(MODES, mode) || (!site && mode === 'inherit')) fail('invalid_request');
  const result = { languageMode: mode, language: mode === 'manual' ? language(value.language) : 'en' };
  if (site) {
    if (typeof value.includeSubdomains !== 'boolean') fail('invalid_request');
    result.host = normalizeHost(value.host);
    result.includeSubdomains = value.includeSubdomains;
  }
  return result;
}

export function emptyState() {
  return {
    schemaVersion: 1, revision: 0,
    global: { languageMode: 'system', language: 'en' }, profiles: [],
    webRtc: { owned: false, enabled: false }, pending: false,
    pendingLanguage: false, pendingWebRtc: false, pendingTimezones: [],
  };
}

export function validateState(value) {
  if (!value || value.schemaVersion !== 1 || !Number.isSafeInteger(value.revision) || value.revision < 0
      || !Array.isArray(value.profiles) || value.profiles.length > MAX_PROFILES
      || typeof value.pending !== 'boolean' || typeof value.webRtc?.owned !== 'boolean'
      || typeof value.webRtc?.enabled !== 'boolean'
      || (value.webRtc.mode !== undefined && !WEBRTC_POLICIES.has(value.webRtc.mode))
      || (value.regionalEnabled !== undefined && typeof value.regionalEnabled !== 'boolean')
      || (value.regionalHostConsent !== undefined && typeof value.regionalHostConsent !== 'boolean')
      || (value.regionalTimezoneConsent !== undefined && typeof value.regionalTimezoneConsent !== 'boolean')
      || (value.regionalExtendedTimezone !== undefined && typeof value.regionalExtendedTimezone !== 'boolean')
      || (value.pendingLanguage !== undefined && typeof value.pendingLanguage !== 'boolean')
      || (value.pendingWebRtc !== undefined && typeof value.pendingWebRtc !== 'boolean')) fail('storage_corrupt');
  const profiles = value.profiles.map(profile => {
    const local = settings(profile, true);
    if (profile.timezone !== undefined) local.timezone = normalizeTimezone(profile.timezone);
    if (profile.extendedTimezone !== undefined && typeof profile.extendedTimezone !== 'boolean') fail('storage_corrupt');
    if (local.timezone && profile.extendedTimezone === true) local.extendedTimezone = true;
    return local;
  });
  const pendingTimezones = value.pendingTimezones === undefined ? [] : value.pendingTimezones;
  if (!Array.isArray(pendingTimezones) || pendingTimezones.length > MAX_PROFILES
      || pendingTimezones.some(host => normalizeHost(host) !== host)
      || new Set(pendingTimezones).size !== pendingTimezones.length
      || new Set(profiles.map(profile => profile.host)).size !== profiles.length) fail('storage_corrupt');
  return {
    schemaVersion: 1, revision: value.revision, global: settings(value.global), profiles,
    webRtc: { owned: value.webRtc.owned, enabled: value.webRtc.enabled,
      ...(value.webRtc.mode !== undefined && { mode: value.webRtc.mode }) },
    pending: value.pending,
    pendingLanguage: value.pendingLanguage ?? value.pending,
    pendingWebRtc: value.pendingWebRtc ?? false, pendingTimezones,
    ...(value.regionalEnabled === undefined ? {} : { regionalEnabled: value.regionalEnabled }),
    ...(value.regionalHostConsent === undefined ? {} : { regionalHostConsent: value.regionalHostConsent }),
    ...(value.regionalTimezoneConsent === undefined ? {} : { regionalTimezoneConsent: value.regionalTimezoneConsent }),
    ...(value.regionalEnabled && value.regionalTimezoneConsent && value.regionalExtendedTimezone
      ? { regionalExtendedTimezone: true } : {}),
  };
}

export function hostRegex(host, includeSubdomains) {
  const escaped = host.replace(/\./gu, '\\.');
  const prefix = includeSubdomains ? '(?:[a-z0-9_-]+\\.)*' : '';
  return `^https?://${prefix}${escaped}\\.?(?::[0-9]+)?/`;
}

export function buildLanguageRules(state, resolveMode, routeLanguage = null) {
  const routeKnown = typeof routeLanguage === 'string' && routeLanguage.length > 0;
  const rules = [];
  const add = (profile, priority, condition, isSite) => {
    const mode = resolveMode(
      isSite ? MODES[profile.languageMode] : 0,
      MODES[state.global.languageMode],
      1,
      routeKnown ? 1 : 0,
      1,
    );
    if (![1, 2, MODES.route].includes(mode)) fail(mode === 5 ? 'route_unavailable' : 'unsupported');
    if (mode === 1 && !isSite) return;
    const selectedLanguage = mode === MODES.route
      ? routeLanguage
      : profile.languageMode === 'inherit' ? state.global.language : profile.language;
    const action = mode === 1
      ? { type: 'allow' }
      : { type: 'modifyHeaders', requestHeaders: [{ header: 'accept-language', operation: 'set', value: selectedLanguage }] };
    rules.push({ id: rules.length + 1, priority, action, condition: { ...condition, resourceTypes: RESOURCE_TYPES } });
  };
  add(state.global, 1, { regexFilter: '^https?://' }, false);
  for (const profile of state.profiles) {
    if (profile.languageMode === 'inherit') continue;
    const depth = profile.host.split('.').length;
    add(profile, 2000 + depth * 2 + (profile.includeSubdomains ? 0 : 1), {
      regexFilter: hostRegex(profile.host, profile.includeSubdomains),
      isUrlFilterCaseSensitive: false,
    }, true);
  }
  return rules;
}

export function createController(api, resolveMode, capabilities = { webRtc: true }, connection = null) {
  let queue = Promise.resolve();
  let privacyGrant = 0;
  let connectionIntent = null;
  let regionalStatus = 'off';
  let regionalZoneUntil = 0;
  const packagedZones = usesPackagedTimezones(api);
  let appliedRouteSignature;
  const activeSites = new Map();
  const decidedSites = new Map();
  let decisionGeneration = 0;
  const clearDecisions = () => {
    decisionGeneration += 1;
    decidedSites.clear();
  };
  async function hasRegionalAccess() {
    try { return await api.permissions.contains({ origins: ['*://*/*'], permissions: ['nativeMessaging'] }); }
    catch { return false; }
  }
  const sameRegionalProfile = (left, right) => ['language', 'timezone', 'country'].every(key =>
    left?.[key]?.state === right?.[key]?.state && left?.[key]?.value === right?.[key]?.value)
    && ['timezone', 'state', 'generation', 'ip', 'family', 'country'].every(key =>
      left?.regionalSnapshot?.[key] === right?.regionalSnapshot?.[key]);

  function sameMixedPolicy(left, right) {
    if (!left?.siteRules || !right?.siteRules) return false;
    const previous = left.siteRules;
    const current = right.siteRules;
    return ['revision', 'omitted', 'defaultRoute'].every(key => previous[key] === current[key])
      && ['primary', 'secondary'].every(role => previous[role].length === current[role].length
        && previous[role].every((rule, index) => rule.kind === current[role][index].kind
          && rule.host === current[role][index].host))
      && sameRegionalProfile(left, right);
  }

  async function cachedSiteDecision(state, hostname) {
    const host = normalizeHost(hostname);
    const policy = connection?.secondaryPolicy?.();
    const entry = decidedSites.get(host);
    if (!state.regionalEnabled || !state.regionalHostConsent || !policy?.siteRules || regionalPlan(policy)
        || !entry?.role || !sameMixedPolicy(entry.policySource, policy)
        || !sameRegionalProfile(entry.policy, policy)) return 'unknown';
    try {
      const allowed = await hasRegionalAccess();
      return allowed && entry.validUntil > Date.now() && entry === decidedSites.get(host)
        && sameMixedPolicy(policy, connection.secondaryPolicy()) ? entry.role : 'unknown';
    } catch {
      return 'unknown';
    }
  }

  function integrationStatus() {
    const service = connection?.serviceCheck?.();
    const expired = Date.now() >= regionalZoneUntil;
    return {
      integration: connection?.status() || 'disconnected',
      nrrConnectionFailure: connection?.failureReason?.() ?? null,
      nrrCapabilityStates: connection?.capabilityStates?.() ?? null,
      nrrBrowserSettings: connection?.browserSettings?.() ?? null,
      nrrSecondaryPolicy: connection?.secondaryPolicy?.() ?? null,
      nrrServiceStatus: service?.status ?? 'unknown',
      nrrServiceCheckedAt: service?.checkedAt ?? null,
      regionalStatus: expired && regionalStatus === 'language_timezone' ? 'language_only'
        : expired && regionalStatus === 'timezone_only' ? 'waiting' : regionalStatus,
    };
  }
  const originFor = profile => profile.host
    ? `*://${profile.includeSubdomains ? '*.' : ''}${profile.host}/*` : '*://*/*';
  const hasRoute = state => state.global.languageMode === 'route'
    || state.profiles.some(profile => profile.languageMode === 'route');

  function routeLanguage() {
    const setting = connection?.secondaryPolicy?.()?.language;
    if (setting?.state !== 'configured') return null;
    try { return language(setting.value); } catch { return null; }
  }

  async function languagePlan(state, requiredRoute) {
    const usesRoute = hasRoute(state);
    if (!usesRoute) return { signature: null, rules: buildLanguageRules(state, resolveMode) };

    const routeProfiles = [state.global, ...state.profiles].filter(profile => profile.languageMode === 'route');
    const nativeAllowed = await api.permissions.contains({ permissions: ['nativeMessaging'] });
    const allowed = new Set(nativeAllowed ? (await Promise.all(routeProfiles.map(async profile =>
      await api.permissions.contains({ origins: [originFor(profile)] }) ? profile : null))).filter(Boolean) : []);
    const route = routeLanguage();
    if (requiredRoute && !allowed.has(requiredRoute)) fail('permission_required');
    if (requiredRoute && !route) fail('route_unavailable');
    if (!route) allowed.clear();
    // An unavailable site route inherits the nearest remaining layer.
    const global = state.global.languageMode === 'route' && !allowed.has(state.global)
      ? { languageMode: 'system', language: 'en' } : state.global;
    const profiles = state.profiles.filter(profile => profile.languageMode !== 'route' || allowed.has(profile));
    return {
      signature: JSON.stringify([allowed.size ? route : null, [...allowed].map(originFor)]),
      rules: buildLanguageRules({ ...state, global, profiles }, resolveMode, route),
    };
  }

  async function installLanguageRules({ rules, signature }) {
    const dnr = api.declarativeNetRequest;
    const currentRules = await dnr.getDynamicRules();
    await dnr.updateDynamicRules({ removeRuleIds: currentRules.map(rule => rule.id), addRules: rules });
    appliedRouteSignature = signature;
  }

  async function syncRouteLanguage(state) {
    if (!hasRoute(state) && typeof appliedRouteSignature !== 'string') return;
    const plan = await languagePlan(state);
    if (plan.signature !== appliedRouteSignature) await installLanguageRules(plan);
  }
  async function read() {
    const data = await api.storage.local.get(STATE_KEY);
    if (!Object.hasOwn(data, STATE_KEY)) return emptyState();
    try {
      return validateState(data[STATE_KEY]);
    } catch {
      return fail('storage_corrupt');
    }
  }
  async function write(state) {
    try {
      await api.storage.local.set({ [STATE_KEY]: state });
    } catch {
      fail('storage_failed');
    }
  }
  async function ensurePermissions(state) {
    const origins = [];
    if (state.pendingLanguage) {
      if (state.global.languageMode === 'manual') origins.push('*://*/*');
      for (const profile of state.profiles) {
        if (profile.languageMode === 'manual' || (profile.languageMode === 'inherit' && state.global.languageMode === 'manual')) {
          origins.push(`*://${profile.includeSubdomains ? '*.' : ''}${profile.host}/*`);
        }
      }
    }
    if (origins.length && !await api.permissions.contains({ origins })) fail('permission_required');
    if (state.pendingWebRtc && state.webRtc.enabled && !await api.permissions.contains({ permissions: ['privacy'] })) fail('permission_required');
  }
  async function applyRegional(state) {
    try {
      await applyRegionalSession(state);
    } finally {
      await syncRouteLanguage(state);
    }
  }

  async function applyRegionalSession(state) {
    const dnr = api.declarativeNetRequest;
    if (!state.regionalEnabled && regionalStatus === 'off') return;
    const policy = connection?.secondaryPolicy?.();
    let plan = state.regionalEnabled && !state.pendingLanguage ? regionalPlan(policy) : null;
    const service = connection?.serviceCheck?.();
    const checkedAt = service?.checkedAt;
    let until = service?.status === 'negotiated' && Number.isFinite(checkedAt) && checkedAt <= Date.now()
      ? checkedAt + MAX_ZONE_AGE : 0;
    const hostPolicy = state.regionalEnabled && state.regionalHostConsent && !state.pendingLanguage && !plan
      && policy?.siteRules && typeof connection.sitePolicy === 'function';
    const mixed = hostPolicy && await hasRegionalAccess();
    if (mixed && decidedSites.size) {
      const recent = [...decidedSites.values()].filter(item => item.role === 'secondary'
        && sameMixedPolicy(item.policySource, policy) && item.validUntil > Date.now());
      const current = recent.at(-1)?.policy;
      if (current) {
        until = Math.min(until, ...recent.map(item => item.validUntil));
        plan = regionalPlan({ ...current, siteRules: {
          defaultRoute: 'primary', exactOnly: true, primary: [],
          secondary: recent.filter(item => sameRegionalProfile(item.policy, current))
            .map(item => ({ kind: 'exact', host: item.host })),
        } });
      }
    }
    if (plan && !await hasRegionalAccess()) plan = null;
    if (plan?.language) {
      try { plan.language = language(plan.language); }
      catch { plan.language = null; }
    }
    try {
      let languageApplied = false;
      let zoneApplied = false;
      try {
        if (dnr.getSessionRules && dnr.updateSessionRules) {
          const rules = await dnr.getSessionRules();
          const addRules = regionalLanguageRules(plan,
            state.global.languageMode === 'manual' ? state.global.language : null, hostRegex, RESOURCE_TYPES);
          const current = rules.filter(rule => rule.id >= REGIONAL_RULE_ID && rule.id <= REGIONAL_RULE_ID + 512);
          if (current.length || addRules.length) {
            await dnr.updateSessionRules({ removeRuleIds: current.map(rule => rule.id), addRules });
          }
          languageApplied = addRules.some(rule => rule.action.requestHeaders?.[0]?.value === plan?.language);
        }
      } finally {
        const zonePlan = plan && state.regionalTimezoneConsent && until > Date.now()
          ? { ...plan, until, extendedTimezone: state.regionalExtendedTimezone === true,
            exceptions: state.profiles.filter(profile => profile.timezone).map(profile => profile.host) }
          : null;
        try {
          zoneApplied = await regionalTimezone(api, zonePlan);
          regionalZoneUntil = zoneApplied ? Math.floor(until / 1000) * 1000 : 0;
        } catch (error) {
          if (packagedZones && (!zonePlan || error.message === 'timezone_registration_failed')) throw error;
        }
      }
      regionalStatus = !state.regionalEnabled ? 'off' : !plan ? 'waiting'
        : languageApplied && zoneApplied ? 'language_timezone'
          : languageApplied ? 'language_only' : zoneApplied ? 'timezone_only' : mixed ? 'site_decisions' : 'waiting';
      if (mixed && !plan) regionalStatus = 'site_decisions';
    } catch (error) {
      regionalStatus = !state.regionalEnabled && packagedZones ? 'cleanup_pending' : 'waiting';
      throw error;
    }
  }
  function updatePending(state) {
    state.pending = state.pendingLanguage || state.pendingWebRtc || state.pendingTimezones.length > 0;
  }

  function storeSiteProfile(state, profile) {
    const index = state.profiles.findIndex(item => item.host === profile.host);
    if (profile.languageMode === 'inherit' && !profile.timezone) {
      if (index >= 0) state.profiles.splice(index, 1);
    } else if (index < 0) {
      if (state.profiles.length >= MAX_PROFILES) fail('too_many_profiles');
      state.profiles.push(profile);
    } else state.profiles[index] = profile;
  }

  async function applyTimezones(state, hosts, recovering = false) {
    if (!hosts.length) return;
    let edit;
    try {
      edit = await siteTimezoneEditor(api);
    } catch (error) {
      if (recovering && error?.message === 'timezone_packaged_unavailable') return;
      throw error;
    }
    const profiles = new Map(state.profiles.map(profile => [profile.host, profile]));
    const completed = new Set();
    let failure;
    for (const host of hosts) {
      try {
        const profile = profiles.get(host);
        await edit(host, profile?.timezone ?? null, profile?.extendedTimezone === true);
        completed.add(host);
      } catch (error) {
        if (!recovering || error?.message !== 'permission_required') failure ??= error;
      }
    }
    const pending = state.pendingTimezones.filter(host => !completed.has(host));
    if (pending.length !== state.pendingTimezones.length) {
      state.pendingTimezones = pending;
      updatePending(state);
      await write(state);
    }
    if (failure) throw failure;
  }

  async function readWebRtc(setting) {
    if (!setting) fail('unsupported');
    const current = await setting.get({});
    // Permission may have been revoked while the browser was processing the change.
    if (!await api.permissions.contains({ permissions: ['privacy'] })) fail('permission_required');
    if (!['not_controllable', 'controlled_by_other_extensions', 'controllable_by_this_extension',
      'controlled_by_this_extension'].includes(current?.levelOfControl)
        || typeof current.value !== 'string' || !current.value) fail('apply_failed');
    return current;
  }

  function ownsRestriction(current, preference) {
    // Profiles created before mode selection only ever requested strict.
    return current.levelOfControl === 'controlled_by_this_extension'
      && current.value === WEBRTC_POLICIES.get(preference.mode ?? 'strict');
  }

  async function applyWebRtc(state, allowSet) {
    if (!capabilities.webRtc) fail('unsupported');
    const setting = api.privacy?.network?.webRTCIPHandlingPolicy;
    let current = await readWebRtc(setting);
    if (state.webRtc.enabled) {
      // On startup an interrupted write may already have succeeded. Never replay it.
      if (allowSet) {
        if (!['controllable_by_this_extension', 'controlled_by_this_extension'].includes(current.levelOfControl)) fail('conflict');
        await setting.set({ value: WEBRTC_POLICIES.get(state.webRtc.mode ?? 'strict'), scope: 'regular' });
        current = await readWebRtc(setting);
        if (!ownsRestriction(current, state.webRtc)) fail('apply_failed');
      }
    } else if (current.levelOfControl !== 'controllable_by_this_extension') {
      if (current.levelOfControl === 'controlled_by_this_extension'
          && ![...WEBRTC_POLICIES.values()].includes(current.value)) fail('conflict');
      // A higher-priority extension or policy can mask our regular value.
      // Clear only our layer so it cannot resurface when that override goes away.
      await setting.clear({ scope: 'regular' });
      current = await readWebRtc(setting);
      // Another controller can legitimately supply the same value after clear().
      if (current.levelOfControl === 'controlled_by_this_extension') fail('apply_failed');
    }
    state.webRtc.owned = ownsRestriction(current, state.webRtc);
    if (!state.webRtc.enabled) delete state.webRtc.mode;
    state.pendingWebRtc = false;
  }

  async function apply(state, scopes, requiredRoute) {
    await ensurePermissions({ ...state, pendingLanguage: scopes.language, pendingWebRtc: scopes.webRtc });
    if (state.pendingLanguage && scopes.language) {
      await installLanguageRules(await languagePlan(state, requiredRoute));
      state.pendingLanguage = false;
      updatePending(state);
      await write(state);
    }
    if (state.pendingWebRtc && scopes.webRtc) {
      await applyWebRtc(state, scopes.allowWebRtcSet);
    }
    updatePending(state);
    await write(state);
  }
  async function revokePrivacy(grant) {
    // The setting and its permission are independent. Never replay a revoke
    // during recovery or drop a newer grant while the original request waits.
    const permission = { permissions: ['privacy'] };
    // Saving a confirmed release can yield to another controller. A retry
    // may only revoke access, never clear a setting written in the meantime.
    const current = await readWebRtc(api.privacy?.network?.webRTCIPHandlingPolicy)
      .catch(() => fail('privacy_revoke_failed'));
    if (current.levelOfControl === 'controlled_by_this_extension') fail('conflict');
    if (grant !== privacyGrant) fail('privacy_revoke_failed');
    try {
      await api.permissions.remove(permission);
      if (await api.permissions.contains(permission) !== false || grant !== privacyGrant) fail('privacy_revoke_failed');
    } catch {
      fail('privacy_revoke_failed');
    }
  }

  async function importPreview(text, state) {
    const rows = previewSiteExceptions(parseSiteExceptions(text), state.profiles);
    const timezoneChanged = row => row.before?.timezone !== row.after.timezone
      || Boolean(row.before?.extendedTimezone) !== Boolean(row.after.extendedTimezone);
    const zones = rows.filter(timezoneChanged);
    if (zones.length) {
      try {
        const missing = new Set(await inspectTimezoneImport(api, zones.map(row => row.after).filter(profile => profile.timezone)));
        for (const row of zones) {
          if (missing.has(row.after.host) || (row.after.extendedTimezone && !packagedZones)) row.blocked = 'timezone';
        }
      } catch {
        for (const row of zones) row.blocked = 'timezone';
      }
    }
    await Promise.all(rows.filter(row => row.status !== 'same' && !row.blocked).map(async row => {
      const { after } = row;
      const language = ['manual', 'route'].includes(after.languageMode);
      if (!language && (!timezoneChanged(row) || !after.timezone)) return;
      const origin = originFor({ ...after, includeSubdomains: language && after.includeSubdomains });
      if (!await api.permissions.contains({ origins: [origin] })) row.missingOrigin = origin;
      if (after.languageMode === 'route' && !routeLanguage()) row.waitingForNrr = true;
    }));
    return rows;
  }

  async function importSites(message, state) {
    const rows = await importPreview(message.text, state);
    if (!Array.isArray(message.hosts) || message.hosts.length > MAX_PROFILES) fail('import_invalid');
    const available = new Map(rows.filter(row => row.status !== 'same').map(row => [row.after.host, row]));
    const selected = new Set(message.hosts);
    if (!selected.size || selected.size !== message.hosts.length
        || [...selected].some(host => typeof host !== 'string' || !available.has(host))) fail('import_invalid');
    const timezoneHosts = [];
    let updateLanguage = state.pendingLanguage;
    for (const host of selected) {
      const { before, after, blocked } = available.get(host);
      if (blocked) fail('import_unavailable');
      const profile = { ...settings(after, true), ...(after.timezone && { timezone: after.timezone }),
        ...(after.extendedTimezone && { extendedTimezone: true }) };
      if (['manual', 'route'].includes(after.languageMode)
          && !await api.permissions.contains({ origins: [originFor(profile)] })) fail('permission_required');
      if (before?.timezone !== after.timezone || Boolean(before?.extendedTimezone) !== Boolean(after.extendedTimezone)) {
        if (after.timezone) await checkSiteTimezonePermission(api, host, after.timezone, after.extendedTimezone === true);
        timezoneHosts.push(host);
      }
      updateLanguage ||= (before?.languageMode ?? 'inherit') !== after.languageMode
        || Boolean(before?.includeSubdomains) !== after.includeSubdomains
        || (after.languageMode === 'manual' && before?.language !== after.language);
      storeSiteProfile(state, profile);
    }
    const pendingTimezones = [...new Set([...state.pendingTimezones, ...timezoneHosts])];
    if (pendingTimezones.length > MAX_PROFILES || state.revision === Number.MAX_SAFE_INTEGER) fail('invalid_state');
    state.pendingTimezones = pendingTimezones;
    state.pendingLanguage = updateLanguage;
    await ensurePermissions({ ...state, pendingWebRtc: false });
    state.revision++;
    updatePending(state);
    await write(state);
    let pending = false;
    try {
      try {
        if (updateLanguage) await apply(state, { language: true, webRtc: false });
      } finally {
        try {
          await applyTimezones(state, timezoneHosts);
        } finally {
          await applyRegional(state);
        }
      }
    } catch {
      // The full intended merge is already saved. Recovery must not
      // replay file import or request permissions after this point.
      pending = true;
    }
    return { ok: true, pending };
  }

  async function execute(message, sender, grant) {
    const trustedUrls = ['ui/popup.html', 'ui/options.html'].map(path => api.runtime.getURL(path));
    if (sender?.id !== api.runtime.id || sender.origin === 'null'
        || !trustedUrls.includes(sender.url?.split(/[?#]/u, 1)[0])) fail('untrusted_sender');
    if (!message || typeof message !== 'object' || typeof message.type !== 'string') fail('invalid_request');
    if (message.type === 'getIntegration') return { ok: true, ...integrationStatus() };
    if (['beginConnectNrr', 'connectNrr', 'disconnectNrr'].includes(message.type)) {
      if (message.confirmed !== true) fail('consent_required');
      if (!connection) fail('unsupported');
      if (message.type === 'beginConnectNrr') {
        connectionIntent = globalThis.crypto.randomUUID();
        return { ok: true, intent: connectionIntent };
      }
      if (message.type === 'connectNrr') {
        if (!await api.permissions.contains({ permissions: ['nativeMessaging'] })) fail('permission_required');
        if (typeof message.intent !== 'string' || message.intent !== connectionIntent) fail('conflict');
        connectionIntent = null;
        await connection.connect();
      } else {
        connectionIntent = null;
        connection.disconnect();
        clearDecisions();
        const regionalState = await serialize(async () => {
          const current = await read();
          if (!current.regionalEnabled) {
            await applyRegional(current);
            return null;
          }
          current.regionalEnabled = false;
          current.regionalHostConsent = false;
          delete current.regionalExtendedTimezone;
          if (packagedZones) current.regionalTimezoneConsent = false;
          if (current.revision < Number.MAX_SAFE_INTEGER) current.revision += 1;
          await write(current);
          await applyRegional(current);
          return { revision: current.revision, regionalEnabled: false, regionalHostConsent: false,
            ...(packagedZones && { regionalTimezoneConsent: false, regionalExtendedTimezone: false }) };
        });
        return { ok: true, ...integrationStatus(), regionalState };
      }
      await syncRegionalProfile();
      return { ok: true, ...integrationStatus() };
    }
    const state = await read();
    if (message.type === 'exportSiteExceptions') return { ok: true, text: exportSiteExceptions(state.profiles) };
    if (message.type === 'previewSiteImport') {
      return { ok: true, baseRevision: state.revision, rows: await importPreview(message.text, state) };
    }
    if (message.type === 'getState') {
      if (capabilities.webRtc && (state.webRtc.owned || state.webRtc.enabled || state.pendingWebRtc)) {
        try {
          state.webRtc.owned = ownsRestriction(await readWebRtc(api.privacy?.network?.webRTCIPHandlingPolicy), state.webRtc);
        } catch {
          state.webRtc.owned = false;
        }
      }
      const localTimezones = await siteTimezoneStatus(api, state.profiles);
      if (packagedZones && !state.regionalTimezoneConsent) localTimezones.siteOnly = true;
      const siteDecision = message.hostname === undefined ? undefined : await cachedSiteDecision(state, message.hostname);
      return { ok: true, state, ...integrationStatus(), localTimezones,
        ...(siteDecision === undefined ? {} : { siteDecision }), capabilities: {
        language: true, timezone: localTimezones.available, route: false,
        webRtc: capabilities.webRtc,
      } };
    }
    if (message.confirmed !== true) fail('consent_required');
    if (message.baseRevision !== state.revision) fail('conflict');
    if (message.type === 'applySiteImport') return importSites(message, state);
    if (message.type === 'setRegionalProfile') {
      if (typeof message.enabled !== 'boolean') fail('invalid_request');
      if (message.extendedTimezone !== undefined && typeof message.extendedTimezone !== 'boolean') fail('invalid_request');
      if (message.extendedTimezone && (!packagedZones || !message.enabled || message.confirmTimezone !== true)) {
        fail('consent_required');
      }
      if (message.enabled && !await hasRegionalAccess()) {
        fail('permission_required');
      }
      if (state.revision === Number.MAX_SAFE_INTEGER) fail('invalid_state');
      // Older profiles may be confirming only permission to look up hostnames.
      if (packagedZones) {
        const confirmingLookups = state.regionalEnabled && !state.regionalHostConsent;
        state.regionalTimezoneConsent = message.enabled && (state.regionalTimezoneConsent === true
          || message.confirmTimezone === true || (!confirmingLookups && message.confirmTimezone === undefined));
        if (!message.enabled || message.extendedTimezone === false) delete state.regionalExtendedTimezone;
        else if (message.extendedTimezone) state.regionalExtendedTimezone = true;
      }
      state.regionalEnabled = message.enabled;
      state.regionalHostConsent = message.enabled;
      if (!message.enabled) clearDecisions();
      state.revision += 1;
      // Recompile existing dynamic rules above the regional priorities before
      // installing session rules, including profiles saved by older builds.
      if (message.enabled) state.pendingLanguage = state.pending = true;
      await write(state);
      try {
        if (message.enabled && state.pendingLanguage) await apply(state, { language: true, webRtc: false });
      } finally {
        if (!message.enabled) regionalStatus = 'waiting';
        await applyRegional(state);
      }
      if (message.enabled) void refreshSites().catch(() => {});
      return { ok: true, ...integrationStatus() };
    }
    let requiredRoute;
    let timezoneHost;
    const scopes = { language: false, webRtc: false };
    const previousSite = host => state.profiles.find(item => item.host === host);
    function keepTimezone(profile, current) {
      if (current?.timezone) {
        profile.timezone = current.timezone;
        if (current.extendedTimezone) profile.extendedTimezone = true;
      }
    }
    async function setTimezone(profile, current, value, explicit = false, extended = false) {
      if (typeof extended !== 'boolean' || (extended && (!packagedZones || value === null))) fail('invalid_request');
      delete profile.extendedTimezone;
      if (value !== null) {
        profile.timezone = normalizeTimezone(value);
        if (extended) profile.extendedTimezone = true;
        await checkSiteTimezonePermission(api, profile.host, profile.timezone, extended);
      }
      if (value !== null || explicit || current?.timezone || state.pendingTimezones.includes(profile.host)) timezoneHost = profile.host;
    }
    switch (message.type) {
      case 'saveProfile': {
        const requested = settings(message.profile, true);
        const current = previousSite(requested.host);
        const profile = requested.languageMode === 'inherit' ? inheritedProfile(requested.host) : requested;
        const hasTimezone = Object.hasOwn(message.profile, 'timezone');
        scopes.language = requested.languageMode !== (current?.languageMode ?? 'inherit')
          || (requested.languageMode !== 'inherit' && (requested.includeSubdomains !== current?.includeSubdomains
            || requested.language !== current?.language || !hasTimezone))
          || (!hasTimezone && state.pendingLanguage);
        if (scopes.language && profile.languageMode === 'route') requiredRoute = profile;
        if (hasTimezone) await setTimezone(profile, current, message.profile.timezone, false, message.profile.extendedTimezone);
        else keepTimezone(profile, current);
        storeSiteProfile(state, profile);
        break;
      }
      case 'setSiteTimezone': {
        const host = normalizeHost(message.host);
        const current = previousSite(host);
        const profile = { ...(current ?? inheritedProfile(host)) };
        if (message.mode === 'inherit') delete profile.timezone;
        else if (message.mode !== 'manual' || typeof message.timezone !== 'string') fail('invalid_request');
        await setTimezone(profile, current, message.mode === 'inherit' ? null : message.timezone, true, message.extendedTimezone);
        storeSiteProfile(state, profile);
        break;
      }
      case 'deleteProfile':
      case 'deleteSiteOverrides': {
        const host = normalizeHost(message.host);
        const current = previousSite(host);
        const profile = inheritedProfile(host);
        scopes.language = Boolean(current && current.languageMode !== 'inherit') || state.pendingLanguage;
        if (message.type === 'deleteSiteOverrides') await setTimezone(profile, current, null);
        else keepTimezone(profile, current);
        storeSiteProfile(state, profile);
        break;
      }
      case 'saveGlobal':
        state.global = settings(message.global);
        if (state.global.languageMode === 'route') requiredRoute = state.global;
        scopes.language = true;
        break;
      case 'releaseWebRtcAndRevoke':
        if (!capabilities.webRtc) fail('unsupported');
        if (message.enabled !== undefined || message.mode !== undefined) fail('invalid_request');
        if (!state.webRtc.enabled && !state.webRtc.owned && !state.pendingWebRtc) {
          const granted = await api.permissions.contains({ permissions: ['privacy'] })
            .catch(() => fail('privacy_revoke_failed'));
          if (granted !== false) await revokePrivacy(grant);
          return { ok: true };
        }
        state.webRtc.enabled = false;
        scopes.webRtc = true;
        break;
      case 'setWebRtc':
        if (!capabilities.webRtc) fail('unsupported');
        if (typeof message.enabled !== 'boolean') fail('invalid_request');
        if (message.mode !== undefined && (!message.enabled || !WEBRTC_POLICIES.has(message.mode))) fail('invalid_request');
        if (message.enabled) state.webRtc.mode = message.mode ?? 'strict';
        state.webRtc.enabled = message.enabled;
        scopes.webRtc = true;
        scopes.allowWebRtcSet = message.enabled;
        break;
      default:
        fail('invalid_request');
    }
    if (scopes.webRtc) state.pendingWebRtc = true;
    if (scopes.language) state.pendingLanguage = true;
    if (timezoneHost && !state.pendingTimezones.includes(timezoneHost)) {
      if (state.pendingTimezones.length >= MAX_PROFILES) fail('too_many_profiles');
      state.pendingTimezones.push(timezoneHost);
    }
    if (message.type !== 'deleteSiteOverrides') {
      await ensurePermissions({ ...state, pendingLanguage: scopes.language, pendingWebRtc: scopes.webRtc });
    }
    if (state.revision === Number.MAX_SAFE_INTEGER) fail('invalid_state');
    state.revision += 1;
    updatePending(state);
    if (requiredRoute) await languagePlan(state, requiredRoute);
    // Persist the requested state before touching browser settings so interruption is recoverable.
    await write(state);
    try {
      try {
        if (scopes.language || scopes.webRtc) await apply(state, scopes, requiredRoute);
      } finally {
        try {
          if (timezoneHost) await applyTimezones(state, [timezoneHost]);
        } finally {
          if (scopes.language || timezoneHost) await applyRegional(state);
        }
      }
    } catch (error) {
      if ((requiredRoute || timezoneHost) && ['permission_required', 'route_unavailable',
        'timezone_registration_failed', 'timezone_packaged_unavailable', 'timezone_file_unavailable',
        'too_many_profiles'].includes(error?.message)) throw error;
      fail('apply_failed');
    }
    // apply() has checked control and persisted the release. A failed
    // permission change must not turn it back into a pending setting change.
    if (message.type === 'releaseWebRtcAndRevoke') await revokePrivacy(grant);
    return { ok: true };
  }
  function serialize(work) {
    const result = queue.then(work);
    queue = result.catch(() => {});
    return result;
  }
  const syncRegionalProfile = () => serialize(async () => applyRegional(await read()));
  function restoreTimezones(state) {
    const timezones = state.profiles.filter(profile => profile.timezone).map(profile => profile.host);
    return applyTimezones(state, [...new Set([...state.pendingTimezones, ...timezones])], true);
  }
  const decideSites = async () => {
    const generation = decisionGeneration;
    const state = await read();
    const policy = connection?.secondaryPolicy?.();
    if (!state.regionalEnabled || !state.regionalHostConsent || !policy?.siteRules || regionalPlan(policy)
        || !connection.sitePolicy) return;
    const now = Date.now();
    // Rank a host by its latest navigation, even if an older tab shares it.
    const recent = new Set();
    for (const host of activeSites.values()) {
      recent.delete(host);
      recent.add(host);
      if (recent.size > 16) recent.delete(recent.values().next().value);
    }
    const hosts = [...recent];
    const selected = new Set(hosts);
    for (const host of decidedSites.keys()) if (!selected.has(host)) decidedSites.delete(host);
    for (let index = 0; index < hosts.length; index += 4) {
      // Check again before disclosing names. Discarding late answers alone is too late.
      if (!await hasRegionalAccess() || generation !== decisionGeneration
          || !sameMixedPolicy(policy, connection.secondaryPolicy())) break;
      const batch = hosts.slice(index, index + 4);
      await Promise.all(batch.map(async host => {
        const cached = decidedSites.get(host);
        if (sameMixedPolicy(cached?.policySource, policy) && cached.checkedAt > now - 10000) return;
        const answer = await connection.sitePolicy(host);
        if (generation !== decisionGeneration || !sameMixedPolicy(policy, connection.secondaryPolicy())) return;
        const role = sameRegionalProfile(answer, policy) && ['primary', 'secondary'].includes(answer?.siteDecision)
          ? answer.siteDecision : 'unknown';
        const checkedAt = Date.now();
        decidedSites.delete(host);
        decidedSites.set(host, { host, role, policySource: policy, policy: answer,
          checkedAt, validUntil: checkedAt + 45000 });
      }));
      if (generation !== decisionGeneration) break;
    }
    await syncRegionalProfile();
  };
  let readingSites = null;
  let sitesChanged = false;
  const refreshSites = () => {
    sitesChanged = true;
    if (!readingSites) {
      readingSites = (async () => {
        while (sitesChanged) {
          sitesChanged = false;
          await decideSites();
        }
      })().finally(() => { readingSites = null; });
    }
    return readingSites;
  };
  const trackSite = (tabId, url, refresh = true) => {
    activeSites.delete(tabId);
    try {
      const parsed = new URL(url);
      if (['http:', 'https:'].includes(parsed.protocol)) activeSites.set(tabId, normalizeHost(parsed.hostname));
    } catch { /* Unsupported URL schemes and literals remain unchanged. */ }
    if (refresh) return refreshSites();
  };
  const refreshRegionalConnection = async () => {
    const generation = decisionGeneration;
    const state = await read();
    if (!state.regionalEnabled && regionalStatus === 'cleanup_pending') return syncRegionalProfile();
    if (!connection || !state.regionalEnabled) return;
    if (await hasRegionalAccess()) {
      if (generation !== decisionGeneration) return;
      await connection.connect();
    } else {
      connection.disconnect();
      clearDecisions();
    }
    // A user disconnect during negotiation invalidates the consent in storage.
    await syncRegionalProfile();
    await refreshSites();
  };
  return {
    handle(message, sender) {
      const grant = privacyGrant;
      return ['getIntegration', 'beginConnectNrr', 'connectNrr', 'disconnectNrr'].includes(message?.type)
        ? execute(message, sender, grant) : serialize(() => execute(message, sender, grant));
    },
    recover: () => serialize(async () => {
      const state = await read();
      if (state.regionalEnabled === false) regionalStatus = 'waiting';
      try {
        try {
          if (state.pendingWebRtc) await apply(state, { webRtc: true, language: false });
        } finally {
          if (state.pendingLanguage) await apply(state, { webRtc: false, language: true });
        }
      } finally {
        try {
          await restoreTimezones(state);
        } finally {
          await applyRegional(state);
        }
      }
    }),
    syncRegionalProfile,
    permissionsChanged(change, removed) {
      const sites = Boolean(change?.origins?.length);
      const native = change?.permissions?.includes('nativeMessaging');
      const privacy = capabilities.webRtc && change?.permissions?.includes('privacy');
      if (!sites && !native && !privacy) return;
      if (privacy && !removed) privacyGrant += 1;
      if (removed && (sites || native)) clearDecisions();
      if (removed && native) {
        // Firefox may keep an established port open after permission removal.
        connectionIntent = null;
        connection?.disconnect();
      }
      return serialize(async () => {
        const state = await read();
        try {
          if (privacy && removed && state.pendingWebRtc && state.webRtc.enabled) {
            state.pendingWebRtc = false;
            updatePending(state);
            await write(state);
          }
          // A grant can finish a requested removal, never enable WebRTC on its own.
          if (privacy && !removed && state.pendingWebRtc && !state.webRtc.enabled) {
            await apply(state, { webRtc: true, language: false });
          }
        } finally {
          try {
            if (sites && packagedZones) await restoreTimezones(state);
          } finally {
            if (sites || native) await applyRegional(state);
          }
        }
      });
    },
    refreshRegionalConnection,
    trackSite,
    refreshSites,
    resetSiteDecisions: () => { clearDecisions(); return syncRegionalProfile(); },
  };
}
