import { MAX_NAMED, readNamedProfiles } from './named-profiles.js';
import { boundedJson, shape } from './profile-transfer.js';

const FORMAT = 'nrr-regional-profiles';
const FIELDS = ['name', 'languageMode', 'language', 'timezone', 'extendedTimezone'];

// Keep site assignments, local IDs and observed connection data out of the file.
function values(profile) {
  return {
    languageMode: profile.languageMode,
    ...(profile.languageMode === 'manual' && { language: profile.language }),
    ...(profile.timezone && { timezone: profile.timezone }),
    ...(profile.extendedTimezone && { extendedTimezone: true }),
  };
}

export function exportNamedProfiles(profiles) {
  return JSON.stringify({ format: FORMAT, version: 1,
    profiles: profiles.map(profile => ({ name: profile.name, ...values(profile) })),
  }, null, 2);
}

function parse(text) {
  let data;
  try { data = boundedJson(text); }
  catch (error) { throw new Error(error.message === 'import_size' ? 'import_size' : 'import_invalid'); }
  if (!shape(data, ['format', 'version', 'profiles']) || data.format !== FORMAT) throw new Error('import_invalid');
  if (data.version !== 1) throw new Error('import_version');
  if (!Array.isArray(data.profiles) || data.profiles.length > MAX_NAMED) throw new Error('import_invalid');
  try {
    // Reuse storage validation, including canonical names, languages and zones.
    return readNamedProfiles(data.profiles.map((profile, index) => {
      if (!shape(profile, FIELDS) || typeof profile.name !== 'string'
          || /[\p{Cs}\p{Cc}\p{Cf}]/u.test(profile.name)
          || (profile.language !== undefined && profile.languageMode !== 'manual')
          || (profile.timezone !== undefined && typeof profile.timezone !== 'string')
          || (profile.extendedTimezone !== undefined && !profile.timezone)) throw new Error();
      return { ...profile, id: String(index) };
    }), []);
  } catch {
    throw new Error('import_invalid');
  }
}

function copyName(name, reserved) {
  // There are at most two libraries and one generated name per incoming row.
  for (let index = 2; index <= MAX_NAMED * 3 + 2; index++) {
    const suffix = ' (' + index + ')';
    const prefix = name.slice(0, 64 - suffix.length).replace(/[\uD800-\uDBFF]$/u, '').trimEnd();
    const next = prefix + suffix;
    if (!reserved.has(next.toLowerCase())) return next;
  }
  throw new Error('too_many_named_profiles');
}

export function previewNamedProfiles(text, saved) {
  const incoming = parse(text);
  const existing = new Map(saved.map(profile => [profile.name.toLowerCase(), profile]));
  // A checkbox change must never rename another copy after the user previews it.
  const reserved = new Set([...existing.keys(), ...incoming.map(profile => profile.name.toLowerCase())]);
  return incoming.map(profile => {
    const { name } = profile;
    const before = existing.get(name.toLowerCase());
    const same = before && JSON.stringify(values(before)) === JSON.stringify(values(profile));
    const status = !before ? 'new' : same ? 'same' : 'conflict';
    const target = status === 'conflict' ? copyName(name, reserved) : name;
    reserved.add(target.toLowerCase());
    return { name, target, status, before: before ? values(before) : null, after: values(profile) };
  });
}

export function importNamedProfiles(text, saved, names) {
  if (!Array.isArray(names) || !names.length || names.length > MAX_NAMED
      || new Set(names).size !== names.length) throw new Error('invalid_request');
  const selected = previewNamedProfiles(text, saved).filter(row => row.status !== 'same' && names.includes(row.name));
  if (selected.length !== names.length) throw new Error('invalid_request');
  if (saved.length + selected.length > MAX_NAMED) throw new Error('too_many_named_profiles');
  const added = selected.map(row => ({ id: crypto.randomUUID(), name: row.target, ...row.after }));
  return readNamedProfiles([...saved, ...added], []);
}
