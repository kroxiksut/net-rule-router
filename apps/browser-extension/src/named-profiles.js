import { normalizeHost, normalizeLanguage } from './profile-values.js';
import { normalizeTimezone } from './site-timezone.js';
import { MAX_SITE_PROFILES } from './profile-transfer.js';

export const MAX_NAMED = 32;

function normalize(value, id) {
  const name = typeof value?.name === 'string' && value.name.length <= 64
    ? value.name.trim().normalize('NFC') : '';
  if (!name || name.length > 64 || /[\p{Cc}\p{Cf}]/u.test(name)
      || typeof id !== 'string' || !/^[a-z0-9-]{1,64}$/iu.test(id)
      || !['inherit', 'system', 'manual'].includes(value.languageMode)
      || (value.extendedTimezone !== undefined && typeof value.extendedTimezone !== 'boolean')
      || (!value.timezone && (value.languageMode === 'inherit' || value.extendedTimezone))) {
    throw new Error('invalid_named_profile');
  }
  const { languageMode } = value;
  return {
    id, name, languageMode, language: languageMode === 'manual' ? normalizeLanguage(value.language) : 'en',
    ...(value.timezone != null && { timezone: normalizeTimezone(value.timezone) }),
    ...(value.extendedTimezone && { extendedTimezone: true }),
  };
}

function checkNames(profiles) {
  const names = new Set(profiles.map(profile => profile.name.toLowerCase()));
  if (names.size !== profiles.length) throw new Error('named_profile_exists');
}

function valuesAt(host, profile) {
  const { id, name, ...values } = profile;
  return { host, includeSubdomains: false, ...values, namedProfileId: id };
}

// Site records keep their own effective values for the rule engine and v1 exports.
export function readNamedProfiles(saved, sites) {
  if (!Array.isArray(saved) || saved.length > MAX_NAMED) throw new Error('storage_corrupt');
  const profiles = saved.map(value => normalize(value, value.id));
  checkNames(profiles);
  const byId = new Map(profiles.map(profile => [profile.id, profile]));
  if (byId.size !== profiles.length) throw new Error('storage_corrupt');
  for (const site of sites) {
    if (site.namedProfileId === undefined) continue;
    const profile = byId.get(site.namedProfileId);
    if (!profile || site.includeSubdomains || site.languageMode !== profile.languageMode
        || site.language !== profile.language || site.timezone !== profile.timezone
        || site.timezoneMode !== profile.timezoneMode
        || site.extendedTimezone !== profile.extendedTimezone) throw new Error('storage_corrupt');
  }
  return profiles;
}

export function editNamedProfiles(state, message) {
  const profiles = state.namedProfiles ??= [];
  const save = message.type === 'saveNamedProfile';
  const create = save && message.profile?.id === undefined;
  const id = create ? crypto.randomUUID() : save ? message.profile?.id : message.id;
  const index = profiles.findIndex(profile => profile.id === id);
  if (!create && index < 0) throw new Error('named_profile_missing');

  if (message.type === 'deleteNamedProfile') {
    profiles.splice(index, 1);
    for (const site of [...state.profiles, ...(state.pausedProfiles ?? [])]) {
      if (site.namedProfileId === id) delete site.namedProfileId;
    }
    return { id, replacements: [] };
  }

  let hosts;
  if (save) {
    const profile = normalize(message.profile, id);
    if (create) {
      if (profiles.length >= MAX_NAMED) throw new Error('too_many_named_profiles');
      profiles.push(profile);
    } else profiles[index] = profile;
    checkNames(profiles);
    // Paused links track template edits without applying or requesting access.
    if (state.pausedProfiles) state.pausedProfiles = state.pausedProfiles.map(site =>
      site.namedProfileId === id ? valuesAt(site.host, profile) : site);
    hosts = state.profiles.filter(site => site.namedProfileId === id).map(site => site.host);
  } else {
    if (!Array.isArray(message.hosts) || !message.hosts.length
        || message.hosts.length > MAX_SITE_PROFILES) throw new Error('invalid_request');
    hosts = message.hosts.map(normalizeHost);
    if (new Set(hosts).size !== hosts.length) throw new Error('invalid_request');
  }
  return { id, replacements: hosts.map(host => valuesAt(host, profiles[index])) };
}
