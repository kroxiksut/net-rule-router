import { normalizeHost, normalizeLanguage } from './profile-values.js';
import { hasTimezoneOverride, timezoneFields } from './site-timezone.js';

export const SITE_EXCEPTION_ALARM = 'site-exception-expiry';
export const TEMPORARY_SITE_DURATIONS = [15, 60, 240, 1440];
export const TEMPORARY_RULE_START = 21000;

function fields(value) {
  const host = normalizeHost(value.host);
  const { languageMode, timezone, timezoneMode } = value;
  if ((languageMode !== undefined && !['manual', 'system'].includes(languageMode))
      || (timezone !== undefined && typeof timezone !== 'string')
      || (languageMode === undefined && timezone === undefined && timezoneMode === undefined)) throw new Error('invalid_request');
  return {
    host,
    ...(languageMode && { languageMode, language: languageMode === 'manual' ? normalizeLanguage(value.language) : 'en' }),
    ...timezoneFields({ timezone, timezoneMode }),
  };
}

export function newTemporarySite(message, now) {
  if (!TEMPORARY_SITE_DURATIONS.includes(message.durationMinutes) || message.includeSubdomains === true) {
    throw new Error('invalid_request');
  }
  return { ...fields(message), startedAt: now, expiresAt: now + message.durationMinutes * 60_000 };
}

export function readTemporarySites(value, maximum) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > maximum) throw new Error('storage_corrupt');
  const sites = value.map(site => {
    const { startedAt, expiresAt } = site;
    if (!Number.isSafeInteger(startedAt) || startedAt < 0 || !Number.isSafeInteger(expiresAt)
        || !TEMPORARY_SITE_DURATIONS.includes((expiresAt - startedAt) / 60_000)) throw new Error('storage_corrupt');
    return { ...fields(site), startedAt, expiresAt };
  });
  if (new Set(sites.map(site => site.host)).size !== sites.length) throw new Error('storage_corrupt');
  return sites;
}

export function activeTemporarySites(state, now = Date.now()) {
  return (state.temporarySiteExceptions ?? []).filter(site => site.startedAt <= now && now < site.expiresAt);
}

export function effectiveTimezoneProfiles(state) {
  const temporary = activeTemporarySites(state).filter(hasTimezoneOverride);
  if (!temporary.length) return state.profiles;
  const hosts = new Set(temporary.map(site => site.host));
  return [...state.profiles.filter(site => !hosts.has(site.host)), ...temporary];
}
