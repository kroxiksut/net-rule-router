import { assignedChannel } from './site-list.js';
import { policyTimezone } from '../site-region.js';
import { normalizeHost } from '../controller.js';

export function previewHostname(value) {
  const input = value.trim();
  if (!input || input.length > 2048 || /[\s\\]/u.test(input)) throw new Error('invalid_host');
  if (!/^https?:\/\//iu.test(input)) return normalizeHost(input);
  const authority = input.slice(input.indexOf('://') + 3).split(/[/?#]/u)[0];
  if (!authority || authority.includes('@')) throw new Error('invalid_host');
  try {
    return normalizeHost(new URL(input).hostname);
  } catch {
    throw new Error('invalid_host');
  }
}

export function previewSite(host, reply) {
  const current = siteSummary(host, reply);
  const state = { ...reply.state, profiles: reply.state.profiles.filter(profile => profile.host !== host) };
  const rules = reply.nrrSecondaryPolicy?.siteRules;
  return {
    current,
    inherited: siteSummary(host, { ...reply, state }),
    hasException: state.profiles.length !== reply.state.profiles.length,
    needsDecision: current.role === 'unknown' && Boolean(rules)
      && (rules.omitted > 0 || !rules.defaultRoute),
  };
}

// Projection of saved choices and browser registrations, never a page observation.
export function siteSummary(host, reply) {
  const { state, localTimezones, regionalStatus } = reply;
  const connected = reply.integration === 'host-responded-unverified' && reply.nrrServiceStatus === 'negotiated';
  const policy = connected ? reply.nrrSecondaryPolicy : null;
  const role = policy ? assignedChannel(host, reply) : 'unknown';
  const secondary = state.regionalEnabled && role === 'secondary';
  const routeLanguage = policy?.language?.state === 'configured' ? policy.language.value : null;
  const matching = state.profiles.filter(profile => profile.host === host
    || (profile.includeSubdomains && host.endsWith(`.${profile.host}`)))
    .sort((a, b) => b.host.length - a.host.length);
  const exact = matching.find(profile => profile.host === host);

  function resolveLanguage(inherit) {
    let waiting = state.pendingLanguage;
    for (const profile of [...matching, state.global]) {
      if (profile.languageMode === 'inherit' || (inherit && profile.host === host)) continue;
      if (profile === state.global && secondary && routeLanguage) {
        const ready = ['language_only', 'language_timezone'].includes(regionalStatus);
        return { value: routeLanguage, source: 'regional', status: ready && !waiting ? 'configured' : 'pending' };
      }
      const byRoute = profile.languageMode === 'route';
      if (byRoute && !routeLanguage) {
        waiting = true;
        continue;
      }
      return {
        value: byRoute ? routeLanguage : profile.languageMode === 'manual' ? profile.language : null,
        source: byRoute ? 'route' : profile.host ? 'site' : 'global',
        sourceHost: profile.host, status: waiting ? 'pending' : 'configured',
      };
    }
    return { value: null, source: 'browser', status: 'pending' };
  }

  const zone = exact?.timezone || (secondary && !localTimezones?.siteOnly ? policyTimezone(policy) : null);
  const registered = exact?.timezone ? localTimezones?.registeredHosts.includes(host)
    : ['timezone_only', 'language_timezone'].includes(regionalStatus);
  const pending = state.pendingTimezones?.includes(host);
  const timezone = {
    value: zone,
    source: exact?.timezone ? 'site' : zone ? 'regional' : 'browser',
    sourceHost: exact?.timezone ? host : undefined,
    status: !localTimezones?.available ? 'unavailable'
      : pending ? 'pending' : !zone ? 'default' : registered ? 'registered' : 'pending',
  };
  return { role, timezone, language: resolveLanguage(false), inherited: resolveLanguage(true), routeLanguage };
}
