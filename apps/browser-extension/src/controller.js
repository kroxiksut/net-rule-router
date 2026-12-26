import { regionalTimezone, siteTimezone } from './site-timezone.js';
import { regionalPlan, regionalLanguageRules, REGIONAL_RULE_ID } from './regional-profile.js';

const STATE_KEY = 'profilesV1';
const MAX_PROFILES = 100;
const MODES = { inherit: 0, system: 1, manual: 2, route: 3 };
const WEBRTC_POLICY = 'disable_non_proxied_udp';
const RESOURCE_TYPES = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'media', 'websocket', 'other'];

function fail(code) {
  throw new Error(code);
}

export function normalizeHost(value) {
  if (typeof value !== 'string' || value.length > 253 || !value || /[\s/:?#@\\*]/u.test(value)) {
    fail('invalid_host');
  }
  let host;
  try {
    host = new URL(`https://${value}`).hostname.replace(/\.$/u, '');
  } catch {
    fail('invalid_host');
  }
  if (!host || host.length > 253 || !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label))) {
    fail('invalid_host');
  }
  return host;
}

function language(value) {
  if (typeof value !== 'string' || value.length > 64 || !/^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/u.test(value)) {
    fail('invalid_language');
  }
  try {
    return Intl.getCanonicalLocales(value)[0];
  } catch {
    return fail('invalid_language');
  }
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
    pendingLanguage: false, pendingWebRtc: false,
  };
}

export function validateState(value) {
  if (!value || value.schemaVersion !== 1 || !Number.isSafeInteger(value.revision) || value.revision < 0
      || !Array.isArray(value.profiles) || value.profiles.length > MAX_PROFILES
      || typeof value.pending !== 'boolean' || typeof value.webRtc?.owned !== 'boolean'
      || typeof value.webRtc?.enabled !== 'boolean'
      || (value.regionalEnabled !== undefined && typeof value.regionalEnabled !== 'boolean')
      || (value.regionalHostConsent !== undefined && typeof value.regionalHostConsent !== 'boolean')
      || (value.pendingLanguage !== undefined && typeof value.pendingLanguage !== 'boolean')
      || (value.pendingWebRtc !== undefined && typeof value.pendingWebRtc !== 'boolean')) fail('storage_corrupt');
  const profiles = value.profiles.map(profile => settings(profile, true));
  if (new Set(profiles.map(profile => profile.host)).size !== profiles.length) fail('storage_corrupt');
  return {
    schemaVersion: 1, revision: value.revision, global: settings(value.global), profiles,
    webRtc: { owned: value.webRtc.owned, enabled: value.webRtc.enabled }, pending: value.pending,
    pendingLanguage: value.pendingLanguage ?? value.pending,
    pendingWebRtc: value.pendingWebRtc ?? false,
    ...(value.regionalEnabled === undefined ? {} : { regionalEnabled: value.regionalEnabled }),
    ...(value.regionalHostConsent === undefined ? {} : { regionalHostConsent: value.regionalHostConsent }),
  };
}

function hostRegex(host, includeSubdomains) {
  const escaped = host.replace(/\./gu, '\\.');
  const prefix = includeSubdomains ? '(?:[a-z0-9-]+\\.)*' : '';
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
  let connectionIntent = null;
  let regionalStatus = 'off';
  const activeSites = new Map();
  const decidedSites = new Map();
  let decisionGeneration = 0;
  const clearDecisions = () => {
    decisionGeneration += 1;
    decidedSites.clear();
  };
  function integrationStatus() {
    const service = connection?.serviceCheck?.();
    return {
      integration: connection?.status() || 'disconnected',
      nrrConnectionFailure: connection?.failureReason?.() ?? null,
      nrrCapabilityStates: connection?.capabilityStates?.() ?? null,
      nrrBrowserSettings: connection?.browserSettings?.() ?? null,
      nrrSecondaryPolicy: connection?.secondaryPolicy?.() ?? null,
      nrrServiceStatus: service?.status ?? 'unknown',
      nrrServiceCheckedAt: service?.checkedAt ?? null,
      regionalStatus,
    };
  }
  function routeLanguage() {
    const policy = connection?.secondaryPolicy?.();
    return policy?.language?.state === 'configured' && typeof policy.language.value === 'string'
      && policy.language.value.length > 0 ? policy.language.value : null;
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
    const dnr = api.declarativeNetRequest;
    if (!state.regionalEnabled && regionalStatus === 'off') return;
    const policy = connection?.secondaryPolicy?.();
    let plan = state.regionalEnabled && !state.pendingLanguage ? regionalPlan(policy) : null;
    const hostPolicy = state.regionalEnabled && state.regionalHostConsent && !state.pendingLanguage && !plan
      && policy?.siteRules && typeof connection.sitePolicy === 'function';
    const mixed = hostPolicy && await api.permissions.contains({ origins: ['*://*/*'], permissions: ['nativeMessaging'] });
    if (mixed && decidedSites.size) {
      const recent = [...decidedSites.values()].filter(item => item.validUntil > Date.now());
      const current = recent.at(-1)?.policy;
      if (current) {
        const sameProfile = value => ['language', 'timezone'].every(key =>
          value[key]?.state === current[key]?.state && value[key]?.value === current[key]?.value)
          && value.regionalSnapshot?.timezone === current.regionalSnapshot?.timezone
          && value.regionalSnapshot?.state === current.regionalSnapshot?.state
          && value.regionalSnapshot?.generation === current.regionalSnapshot?.generation;
        plan = regionalPlan({ ...current, siteRules: {
          defaultRoute: 'primary', exactOnly: true, primary: [],
          secondary: recent.filter(item => sameProfile(item.policy))
            .map(item => ({ kind: 'exact', host: item.host })),
        } });
      }
    }
    if (plan && !await api.permissions.contains({ origins: ['*://*/*'], permissions: ['nativeMessaging'] })) plan = null;
    if (plan?.language) {
      try { plan.language = language(plan.language); }
      catch { plan.language = null; }
    }
    try {
      let languageApplied = false;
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
      let zoneApplied = false;
      try { zoneApplied = await regionalTimezone(api, plan); } catch { /* The browser may reject a script pattern. */ }
      regionalStatus = !state.regionalEnabled ? 'off' : !plan ? 'waiting'
        : languageApplied && zoneApplied ? 'language_timezone'
          : languageApplied ? 'language_only' : zoneApplied ? 'timezone_only' : mixed ? 'site_decisions' : 'waiting';
      if (mixed && !plan) regionalStatus = 'site_decisions';
    } catch (error) {
      regionalStatus = 'waiting';
      throw error;
    }
  }
  async function apply(state, scopes = { language: state.pendingLanguage, webRtc: state.pendingWebRtc }) {
    await ensurePermissions({ ...state, pendingLanguage: scopes.language, pendingWebRtc: scopes.webRtc });
    if (state.pendingLanguage && scopes.language) {
      const rules = buildLanguageRules(state, resolveMode, routeLanguage());
      const currentRules = await api.declarativeNetRequest.getDynamicRules();
      await api.declarativeNetRequest.updateDynamicRules({ removeRuleIds: currentRules.map(rule => rule.id), addRules: rules });
      state.pendingLanguage = false;
      state.pending = state.pendingWebRtc;
      await write(state);
    }
    const setting = api.privacy?.network?.webRTCIPHandlingPolicy;
    if (state.pendingWebRtc && scopes.webRtc) {
      if (!capabilities.webRtc) fail('unsupported');
      if (!setting) fail('unsupported');
      const current = await setting.get({});
      if (state.webRtc.enabled) {
        if (!['controllable_by_this_extension', 'controlled_by_this_extension'].includes(current.levelOfControl)) fail('conflict');
        await setting.set({ value: WEBRTC_POLICY, scope: 'regular' });
        const applied = await setting.get({});
        if (applied.value !== WEBRTC_POLICY || applied.levelOfControl !== 'controlled_by_this_extension') fail('apply_failed');
        state.webRtc.owned = true;
      } else {
        if (current.levelOfControl === 'controlled_by_this_extension' && current.value === WEBRTC_POLICY) {
          await setting.clear({ scope: 'regular' });
        }
        state.webRtc.owned = false;
      }
      state.pendingWebRtc = false;
    }
    state.pending = state.pendingLanguage || state.pendingWebRtc;
    await write(state);
  }
  async function execute(message, sender) {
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
          if (!current.regionalEnabled) return null;
          current.regionalEnabled = false;
          current.regionalHostConsent = false;
          if (current.revision < Number.MAX_SAFE_INTEGER) current.revision += 1;
          await write(current);
          await applyRegional(current);
          return { revision: current.revision, regionalEnabled: false, regionalHostConsent: false };
        });
        return { ok: true, ...integrationStatus(), regionalState };
      }
      await syncRegionalProfile();
      return { ok: true, ...integrationStatus() };
    }
    const state = await read();
    if (message.type === 'setSiteTimezone') {
      if (message.confirmed !== true) fail('consent_required');
      if (message.baseRevision !== state.revision) fail('conflict');
      const host = normalizeHost(message.host);
      if (message.mode === 'inherit') await siteTimezone(api, host, null);
      else if (message.mode === 'manual') await siteTimezone(api, host, message.timezone);
      else fail('invalid_request');
      await applyRegional(state);
      return { ok: true };
    }
    if (message.type === 'getState') {
      const setting = api.privacy?.network?.webRTCIPHandlingPolicy;
      if (state.webRtc.owned) {
        try {
          const current = setting && await setting.get({});
          state.webRtc.owned = current?.value === WEBRTC_POLICY && current.levelOfControl === 'controlled_by_this_extension';
        } catch {
          state.webRtc.owned = false;
        }
      }
      return { ok: true, state, ...integrationStatus(), capabilities: {
        language: true, timezone: false, route: false,
        webRtc: capabilities.webRtc,
      } };
    }
    if (message.confirmed !== true) fail('consent_required');
    if (message.baseRevision !== state.revision) fail('conflict');
    if (message.type === 'setRegionalProfile') {
      if (typeof message.enabled !== 'boolean') fail('invalid_request');
      if (message.enabled && !await api.permissions.contains({ origins: ['*://*/*'], permissions: ['nativeMessaging'] })) {
        fail('permission_required');
      }
      if (state.revision === Number.MAX_SAFE_INTEGER) fail('invalid_state');
      state.regionalEnabled = message.enabled;
      state.regionalHostConsent = message.enabled;
      if (!message.enabled) clearDecisions();
      state.revision += 1;
      // Recompile existing dynamic rules above the regional priorities before
      // installing session rules, including profiles saved by older builds.
      if (message.enabled) state.pendingLanguage = state.pending = true;
      await write(state);
      if (message.enabled && state.pendingLanguage) await apply(state, { language: true, webRtc: false });
      if (!message.enabled) regionalStatus = 'waiting';
      await applyRegional(state);
      if (message.enabled) void refreshSites().catch(() => {});
      return { ok: true, ...integrationStatus() };
    }
    switch (message.type) {
      case 'saveProfile': {
        const profile = settings(message.profile, true);
        if (profile.languageMode === 'inherit') {
          state.profiles = state.profiles.filter(item => item.host !== profile.host);
          break;
        }
        const index = state.profiles.findIndex(item => item.host === profile.host);
        if (index < 0) {
          if (state.profiles.length >= MAX_PROFILES) fail('too_many_profiles');
          state.profiles.push(profile);
        } else state.profiles[index] = profile;
        break;
      }
      case 'deleteProfile':
        state.profiles = state.profiles.filter(profile => profile.host !== normalizeHost(message.host));
        break;
      case 'saveGlobal':
        state.global = settings(message.global);
        break;
      case 'setWebRtc':
        if (!capabilities.webRtc) fail('unsupported');
        if (typeof message.enabled !== 'boolean') fail('invalid_request');
        state.webRtc.enabled = message.enabled;
        break;
      default:
        fail('invalid_request');
    }
    buildLanguageRules(state, resolveMode, routeLanguage());
    const scopes = { language: message.type !== 'setWebRtc', webRtc: message.type === 'setWebRtc' };
    if (scopes.webRtc) state.pendingWebRtc = true;
    else state.pendingLanguage = true;
    await ensurePermissions({ ...state, pendingLanguage: scopes.language, pendingWebRtc: scopes.webRtc });
    if (state.revision === Number.MAX_SAFE_INTEGER) fail('invalid_state');
    state.revision += 1;
    state.pending = true;
    // Persist the requested state before touching browser settings so interruption is recoverable.
    await write(state);
    try {
      await apply(state, scopes);
      if (scopes.language) await applyRegional(state);
    } catch {
      fail('apply_failed');
    }
    return { ok: true };
  }
  function serialize(work) {
    const result = queue.then(work);
    queue = result.catch(() => {});
    return result;
  }
  const syncRegionalProfile = () => serialize(async () => applyRegional(await read()));
  const decideSites = async () => {
    const state = await read();
    const policy = connection?.secondaryPolicy?.();
    if (!state.regionalEnabled || !state.regionalHostConsent || !policy?.siteRules || regionalPlan(policy)
        || !connection.sitePolicy
        || !await api.permissions.contains({ origins: ['*://*/*'], permissions: ['nativeMessaging'] })) return;
    const generation = decisionGeneration;
    const now = Date.now();
    const hosts = [...new Set(activeSites.values())].slice(-16);
    const selected = new Set(hosts);
    for (const host of decidedSites.keys()) if (!selected.has(host)) decidedSites.delete(host);
    for (let index = 0; index < hosts.length; index += 4) {
      const batch = hosts.slice(index, index + 4);
      await Promise.all(batch.map(async host => {
        if (decidedSites.get(host)?.checkedAt > now - 10000) return;
        const answer = await connection.sitePolicy(host);
        if (generation !== decisionGeneration) return;
        if (answer?.siteDecision === 'secondary') {
          decidedSites.delete(host);
          decidedSites.set(host, { host, policy: answer, checkedAt: Date.now(), validUntil: Date.now() + 45000 });
        } else {
          decidedSites.set(host, { host, checkedAt: Date.now(), validUntil: 0 });
        }
      }));
      if (!(await read()).regionalEnabled) break;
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
    const state = await read();
    if (!connection || !state.regionalEnabled) return;
    if (await api.permissions.contains({ origins: ['*://*/*'], permissions: ['nativeMessaging'] })) {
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
    handle: (message, sender) => ['getIntegration', 'beginConnectNrr', 'connectNrr', 'disconnectNrr'].includes(message?.type)
      ? execute(message, sender) : serialize(() => execute(message, sender)),
    recover: () => serialize(async () => {
      const state = await read();
      if (state.pending) await apply(state);
      if (state.regionalEnabled === false) regionalStatus = 'waiting';
      await applyRegional(state);
    }),
    syncRegionalProfile,
    refreshRegionalConnection,
    trackSite,
    refreshSites,
    resetSiteDecisions: () => { clearDecisions(); return syncRegionalProfile(); },
  };
}
