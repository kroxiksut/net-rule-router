import { validBrowserHost, SITE_RULE_LIMIT } from './regional-profile.js';

const WINDOWS_CHROMIUM_HOST = 'netrulerouter.chromium.v1';
const STANDARD_HOST = 'netrulerouter';
const TIMEOUT_MS = 5000;
const SERVICE_RETRY_DELAY_MS = 350;
const CAPABILITY_NAMES = ['language', 'timezone', 'webrtc'];
const CAPABILITY_STATES = ['supported', 'applied', 'unsupported', 'unknown'];
const SERVICE_STATES = ['negotiated', 'unavailable', 'unknown'];

function readSiteRules(report) {
  if (!report || !Array.isArray(report.primary) || !Array.isArray(report.secondary)
      || report.primary.length + report.secondary.length > SITE_RULE_LIMIT
      || !Number.isSafeInteger(report.omitted) || report.omitted < 0 || report.omitted > 0xffffffff
      || (report.revision !== null && (typeof report.revision !== 'string'
        || !/^[A-Za-z0-9._:-]{1,128}$/u.test(report.revision)))) return null;
  const parsed = { revision: report.revision, primary: [], secondary: [], omitted: report.omitted };
  if (report.omitted === 0 && ['primary', 'secondary'].includes(report.default_route)) {
    parsed.defaultRoute = report.default_route;
  }
  if (report.explicit_domains === true && report.omitted > 0 && report.revision && report.default_route == null) {
    parsed.explicitDomains = true;
  }
  for (const role of ['primary', 'secondary']) {
    for (const entry of report[role]) {
      if (!['exact', 'suffix'].includes(entry?.kind) || !validBrowserHost(entry.host)) return null;
      parsed[role].push({ kind: entry.kind, host: entry.host });
    }
  }
  if (report.secondary_decisions !== undefined) {
    const decisions = report.secondary_decisions;
    if (!parsed.revision || !parsed.omitted || report.explicit_domains != null || report.default_route != null
        || !Array.isArray(decisions) || decisions.length !== parsed.secondary.length) return null;
    const byName = new Map();
    for (const [index, role] of decisions.entries()) {
      const { host } = parsed.secondary[index];
      if (!['primary', 'secondary', 'unknown'].includes(role)
          || (byName.has(host) && byName.get(host) !== role)) return null;
      byName.set(host, role);
    }
    parsed.secondaryDecisions = [...decisions];
  }
  return parsed;
}

function classifyNativeFailure(message) {
  if (typeof message !== 'string') return 'disconnected';
  if (/not found|not registered/i.test(message)) return 'not-found';
  if (/forbidden|not allowed|permission/i.test(message)) return 'permission';
  if (/failed to start/i.test(message)) return 'launch';
  if (/has exited/i.test(message)) return 'exited';
  if (/communicating/i.test(message)) return 'protocol';
  return 'disconnected';
}

export function readSecondaryPolicy(report) {
  if (report?.version !== 1) return null;
  const field = (value, limit) => {
    if (value?.state === 'unknown') return { state: 'unknown' };
    if (value?.source !== 'secondary') return null;
    if (value.state === 'browser-default' || value.state === 'follow-route') {
      return { state: value.state };
    }
    if (value.state !== 'configured' || typeof value.value !== 'string'
        || !value.value || value.value.length > limit || !/^[A-Za-z0-9_+./-]+$/u.test(value.value)) return null;
    return { state: 'configured', value: value.value };
  };
  const language = field(report.language, 64);
  const timezone = field(report.timezone, 128);
  if (!language || !timezone) return null;
  if (report.channel !== 'secondary') return { language, timezone };
  const country = field(report.country, 2);
  const siteRules = readSiteRules(report.site_rules);
  const siteDecision = ['primary', 'secondary', 'unknown'].includes(report.site_decision)
    ? report.site_decision : null;
  const rawSnapshot = report.regionalSnapshot;
  let regionalSnapshot;
  if (rawSnapshot !== undefined && rawSnapshot !== null) {
    if (!rawSnapshot || typeof rawSnapshot !== 'object'
        || !['current', 'stale'].includes(rawSnapshot.state)
        || typeof rawSnapshot.ip !== 'string' || rawSnapshot.ip.length > 45
        || !/^[0-9A-Fa-f:.]+$/u.test(rawSnapshot.ip)
        || ![4, 6].includes(rawSnapshot.family)
        || typeof rawSnapshot.generation !== 'string'
        || !/^[0-9a-f]{64}$/u.test(rawSnapshot.generation)
        || typeof rawSnapshot.provider !== 'string' || rawSnapshot.provider.length > 64
        || !/^[a-z0-9]+(?:[._-][a-z0-9]+)*$/u.test(rawSnapshot.provider)
        || (rawSnapshot.country !== null && (typeof rawSnapshot.country !== 'string'
          || !/^[A-Z]{2}$/u.test(rawSnapshot.country)))
        || (rawSnapshot.timezone !== null && (typeof rawSnapshot.timezone !== 'string'
          || rawSnapshot.timezone.length > 127 || !/^[A-Za-z0-9_+./-]+$/u.test(rawSnapshot.timezone)))
        || !Number.isSafeInteger(rawSnapshot.observed_at) || rawSnapshot.observed_at < 0) return null;
    regionalSnapshot = {
      state: rawSnapshot.state,
      ip: rawSnapshot.ip,
      family: rawSnapshot.family,
      generation: rawSnapshot.generation,
      provider: rawSnapshot.provider,
      country: rawSnapshot.country,
      timezone: rawSnapshot.timezone,
      observedAt: rawSnapshot.observed_at,
    };
  }
  return {
    language, timezone, channel: 'secondary',
    country: country?.state === 'configured' && /^[A-Z]{2}$/u.test(country.value) ? country : { state: 'unknown' },
    ...(regionalSnapshot ? { regionalSnapshot } : {}),
    ...(siteRules ? { siteRules } : {}),
    ...(siteDecision ? { siteDecision } : {}),
  };
}

function readCapabilityStates(message, requestId) {
  if (!message || message.type !== 'capabilities' || message.protocol !== 1
      || message.requestId !== requestId || message.hostIdentity !== 'unverified'
      || message.service !== 'unknown') return null;
  const states = {};
  for (const name of CAPABILITY_NAMES) {
    const report = message.capabilities?.[name];
    if (!CAPABILITY_STATES.includes(report?.state)
        || typeof report.reason !== 'string' || report.reason.length > 64
        || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(report.reason)) return null;
    states[name] = report.state;
  }
  return states;
}

function readBrowserSettings(report) {
  if (report?.version !== 1) return null;
  const settings = { version: 1 };
  for (const name of CAPABILITY_NAMES) {
    const setting = report[name];
    if (setting?.state !== 'unknown' || setting.source !== 'unknown'
        || setting.inheritance !== 'unknown' || Object.keys(setting).length !== 3) return null;
    settings[name] = { state: setting.state, source: setting.source, inheritance: setting.inheritance };
  }
  return settings;
}

export function nativeHostName(api, os) {
  // On Windows a legacy Chrome registration can shadow the Yandex entry.
  const chromium = api.runtime.getURL?.('')?.startsWith('chrome-extension:');
  return !chromium ? STANDARD_HOST : os === 'win' ? WINDOWS_CHROMIUM_HOST
    : os ? STANDARD_HOST : null;
}

export function createNativeConnection(api, os) {
  const host = nativeHostName(api, os);
  let state = 'disconnected';
  let capabilityStates = null;
  let browserSettings = null;
  let secondaryPolicy = null;
  let supportsPolicy = false;
  let activePort = null;
  const pendingSites = new Map();
  let connectionAttempt = null;
  let settle = null;
  let failureReason = null;
  const listeners = new Set();
  let serviceCheck = { status: 'unknown', checkedAt: null };

  function close(next, reason = null) {
    const port = activePort;
    activePort = null;
    connectionAttempt = null;
    state = next;
    failureReason = reason;
    capabilityStates = null;
    browserSettings = null;
    secondaryPolicy = null;
    supportsPolicy = false;
    for (const resolve of pendingSites.values()) resolve(null);
    pendingSites.clear();
    serviceCheck = { status: 'unknown', checkedAt: null };
    if (settle) {
      const finish = settle;
      settle = null;
      finish(next);
    }
    if (port) {
      try { port.disconnect(); } catch { /* The browser may already have closed it. */ }
    }
    if (next !== 'disconnected') for (const listener of listeners) listener();
  }

  async function connect() {
    if (connectionAttempt) return connectionAttempt;
    close('disconnected');
    let port;
    try {
      if (!host) throw new Error('platform_unknown');
      if (typeof api.runtime.connectNative !== 'function') {
        close('unavailable', 'api-unavailable');
        return state;
      }
      port = api.runtime.connectNative(host);
    } catch {
      close('unavailable', 'launch');
      return state;
    }
    activePort = port;
    state = 'connecting';
    const requestId = globalThis.crypto.randomUUID();
    let capabilityRequestId = null;
    let serviceRequestId = null;
    let policyRequestId = null;
    let serviceRetryUsed = false;
    let serviceRetryTimer;
    const attempt = new Promise(resolve => {
      function finishHostConnection() {
        state = 'host-responded-unverified';
        const finish = settle;
        settle = null;
        finish(state);
      }
      function requestServiceNegotiation() {
        serviceRequestId = globalThis.crypto.randomUUID();
        try {
          port.postMessage({ type: 'service-negotiate', protocol: 1, requestId: serviceRequestId });
        } catch {
          close('unavailable', 'disconnected');
        }
      }
      // The service socket can appear after hello, or disappear between the
      // probe and the policy read. The Windows host consumes its snapshot on
      // read, so both cases need a fresh probe under the original deadline.
      function retryService() {
        if (!supportsPolicy || serviceRetryUsed) return false;
        serviceRetryUsed = true;
        policyRequestId = null;
        serviceRetryTimer = setTimeout(() => {
          serviceRetryTimer = undefined;
          requestServiceNegotiation();
        }, SERVICE_RETRY_DELAY_MS);
        return true;
      }
      const timer = setTimeout(() => {
        if (serviceRequestId === null) close('unavailable', 'timeout');
        else finishHostConnection();
      }, TIMEOUT_MS);
      settle = result => {
        connectionAttempt = null;
        clearTimeout(timer);
        clearTimeout(serviceRetryTimer);
        resolve(result);
      };
      port.onDisconnect.addListener(() => {
        const reason = classifyNativeFailure(api.runtime.lastError?.message);
        if (activePort !== port) return;
        close('unavailable', state === 'host-responded-unverified' ? 'ended' : reason);
      });
      port.onMessage.addListener(message => {
        if (activePort !== port) return;
        if (state !== 'connecting') {
          if (message?.type === 'secondary-policy-get' && message.protocol === 1) {
            pendingSites.get(message.requestId)?.(readSecondaryPolicy(message.policy));
          }
          return;
        }
        if (serviceRetryTimer !== undefined) return;
        if (policyRequestId !== null) {
          if (message?.type !== 'secondary-policy-get' || message.protocol !== 1
              || message.requestId !== policyRequestId) return;
          if (message.policy === null && retryService()) return;
          secondaryPolicy = readSecondaryPolicy(message.policy);
          finishHostConnection();
          return;
        }
        if (serviceRequestId === null && capabilityRequestId === null) {
          if (!message || message.type !== 'hello' || message.protocol !== 1
              || message.requestId !== requestId || message.product !== 'NetRuleRouter'
              || message.service !== 'unknown') {
            close('incompatible');
            return;
          }
          supportsPolicy = message.policyReadVersion === 1;
          // Previous protocol-1 hosts exit when sent an unknown request.
          if (message.capabilitiesVersion !== 1) {
            requestServiceNegotiation();
            return;
          }
          capabilityRequestId = globalThis.crypto.randomUUID();
          try {
            port.postMessage({ type: 'capabilities-get', protocol: 1, requestId: capabilityRequestId });
          } catch {
            close('unavailable', 'disconnected');
          }
          return;
        }
        if (serviceRequestId === null) {
          capabilityStates = readCapabilityStates(message, capabilityRequestId);
          if (capabilityStates === null) {
            close('incompatible');
            return;
          }
          browserSettings = readBrowserSettings(message.browserSettings);
          requestServiceNegotiation();
          return;
        }
        if (message?.type !== 'service-negotiate' || message.protocol !== 1
            || message.product !== 'NetRuleRouter' || message.requestId !== serviceRequestId
            || !SERVICE_STATES.includes(message.service)) return;
        serviceCheck = { status: message.service, checkedAt: Date.now() };
        if (message.service !== 'negotiated' && retryService()) return;
        if (supportsPolicy && message.service === 'negotiated') {
          policyRequestId = globalThis.crypto.randomUUID();
          try {
            port.postMessage({ type: 'secondary-policy-get', protocol: 1, requestId: policyRequestId });
          } catch {
            close('unavailable', 'disconnected');
          }
          return;
        }
        finishHostConnection();
      });
    });
    connectionAttempt = attempt;
    try {
      port.postMessage({ type: 'hello', protocol: 1, requestId });
    } catch {
      close('unavailable', 'disconnected');
    }
    return attempt;
  }

  return {
    connect,
    sitePolicy(hostname, timeout = TIMEOUT_MS) {
      if (!activePort || state !== 'host-responded-unverified' || !supportsPolicy || serviceCheck.status !== 'negotiated'
          || pendingSites.size >= 4) return Promise.resolve(null);
      const requestId = globalThis.crypto.randomUUID();
      return new Promise(resolve => {
        const finish = result => {
          clearTimeout(timer);
          pendingSites.delete(requestId);
          resolve(result);
        };
        const timer = setTimeout(() => finish(null), Math.min(timeout, TIMEOUT_MS));
        pendingSites.set(requestId, finish);
        try {
          activePort.postMessage({ type: 'secondary-policy-get', protocol: 1, requestId, hostname });
        } catch {
          close('unavailable', 'disconnected');
        }
      });
    },
    onUnavailable: listener => listeners.add(listener),
    disconnect: () => close('disconnected'),
    status: () => state,
    failureReason: () => failureReason,
    capabilityStates: () => capabilityStates && { ...capabilityStates },
    browserSettings: () => browserSettings && structuredClone(browserSettings),
    secondaryPolicy: () => secondaryPolicy && structuredClone(secondaryPolicy),
    policyReadStatus() {
      if (state !== 'host-responded-unverified') return 'unknown';
      if (!supportsPolicy) return 'unsupported';
      if (serviceCheck.status !== 'negotiated') return 'unknown';
      if (!secondaryPolicy) return 'unavailable';
      const rules = secondaryPolicy.siteRules;
      if (rules?.omitted && !rules.explicitDomains && !rules.secondaryDecisions) return 'partial';
      return 'ready';
    },
    serviceCheck: () => ({ ...serviceCheck }),
  };
}
