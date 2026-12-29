import { normalizeHost, normalizeLanguage } from './profile-values.js';
import { normalizeTimezone } from './site-timezone.js';

export const MAX_SITE_PROFILES = 100;
export const MAX_TRANSFER_BYTES = 64 * 1024;
const FORMAT = 'nrr-site-exceptions';
const FIELDS = ['host', 'includeSubdomains', 'languageMode', 'language', 'timezone', 'extendedTimezone'];

function shape(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).every(key => keys.includes(key));
}

function boundedJson(text) {
  if (typeof text !== 'string') throw new Error('import_invalid');
  if (text.length > MAX_TRANSFER_BYTES || new TextEncoder().encode(text).length > MAX_TRANSFER_BYTES) {
    throw new Error('import_size');
  }
  // A transfer is a root object, an array and flat records. Limit depth
  // before parsing, while ignoring braces and brackets in JSON strings.
  let depth = 0;
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (quoted && char === '\\') index++;
    else if (char === '"') quoted = !quoted;
    else if (!quoted && (char === '{' || char === '[') && ++depth > 3) throw new Error('import_invalid');
    else if (!quoted && (char === '}' || char === ']')) depth--;
  }
  return JSON.parse(text);
}

function compact(profile) {
  return {
    host: profile.host,
    includeSubdomains: profile.languageMode !== 'inherit' && profile.includeSubdomains,
    languageMode: profile.languageMode,
    ...(profile.languageMode === 'manual' && { language: profile.language }),
    ...(profile.timezone && { timezone: profile.timezone }),
    ...(profile.timezone && profile.extendedTimezone && { extendedTimezone: true }),
  };
}

export function exportSiteExceptions(profiles) {
  return JSON.stringify({ format: FORMAT, version: 1,
    profiles: profiles.filter(profile => profile.languageMode !== 'inherit' || profile.timezone).map(compact),
  }, null, 2);
}

export function parseSiteExceptions(text) {
  let document;
  try { document = boundedJson(text); }
  catch (error) { throw new Error(error.message === 'import_size' ? 'import_size' : 'import_invalid'); }
  if (!shape(document, ['format', 'version', 'profiles']) || document.format !== FORMAT) throw new Error('import_invalid');
  if (document.version !== 1) throw new Error('import_version');
  if (!Array.isArray(document.profiles) || document.profiles.length > MAX_SITE_PROFILES) throw new Error('import_invalid');
  const seen = new Set();
  return document.profiles.map(value => {
    try {
      if (!shape(value, FIELDS) || !['inherit', 'system', 'manual', 'route'].includes(value.languageMode)
          || typeof value.includeSubdomains !== 'boolean'
          || (value.language !== undefined && value.languageMode !== 'manual')
          || (value.extendedTimezone !== undefined && (typeof value.extendedTimezone !== 'boolean' || !value.timezone))
          || (value.languageMode === 'inherit' && (!value.timezone || value.includeSubdomains))) throw new Error();
      const host = normalizeHost(value.host);
      if (seen.has(host)) throw new Error();
      seen.add(host);
      return compact({ ...value, host,
        ...(value.languageMode === 'manual' && { language: normalizeLanguage(value.language) }),
        ...(value.timezone !== undefined && { timezone: normalizeTimezone(value.timezone) }),
      });
    } catch {
      throw new Error('import_invalid');
    }
  });
}

export function previewSiteExceptions(incoming, saved) {
  const byHost = new Map(saved.map(profile => [profile.host, compact(profile)]));
  return incoming.map(after => {
    const before = byHost.get(after.host) ?? null;
    return { before, after, status: !before ? 'new' : JSON.stringify(before) === JSON.stringify(after) ? 'same' : 'conflict' };
  });
}
