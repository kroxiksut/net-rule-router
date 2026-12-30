function canonicalZone(value) {
  if (typeof value !== 'string' || !/^[A-Za-z][A-Za-z0-9_+/-]{0,127}$/u.test(value)) return null;
  try {
    return new Intl.DateTimeFormat('en', { timeZone: value }).resolvedOptions().timeZone;
  } catch {
    return null;
  }
}

export function policyTimezone(profile) {
  if (profile?.timezone?.state === 'configured') return canonicalZone(profile.timezone.value);
  if (profile?.timezone?.state === 'follow-route' && profile.regionalSnapshot?.state === 'current') {
    return canonicalZone(profile.regionalSnapshot.timezone);
  }
  return null;
}

export function decideSiteRegion({ host, mode, choice = {}, profile, remembered }) {
  if (mode === 'inherit') return { status: 'inherit' };
  if (!host || profile?.channel !== 'secondary') {
    return { status: mode === 'manual' ? 'manual-unverified' : 'exit-unknown' };
  }
  const baseline = policyTimezone(profile);
  const country = profile.country?.state === 'configured' ? profile.country.value : null;
  const chosenZone = canonicalZone(choice.timezone);
  if (choice.timezone && !chosenZone) return { status: 'invalid' };
  if (!baseline) return { status: mode === 'manual' ? 'manual-unverified' : 'timezone-unknown' };
  if (chosenZone && chosenZone !== baseline) {
    const observed = profile.regionalSnapshot?.state === 'current' ? profile.regionalSnapshot : null;
    const acknowledgement = JSON.stringify([host, profile.channel, baseline, chosenZone,
      country, profile.language?.value ?? null, choice.language ?? null,
      observed?.generation ?? null, profile.timezone.state, observed?.country ?? null]);
    return { status: mode === 'manual' && remembered === acknowledgement ? 'acknowledged' : 'conflict',
      timezone: baseline, acknowledgement: mode === 'manual' ? acknowledgement : null };
  }
  return { status: mode === 'manual' ? 'consistent' : 'ready', timezone: baseline };
}

export async function savedMismatch(storage, host) {
  if (typeof host !== 'string' || !host || host.length > 253) return null;
  const key = `siteRegionMismatchV2:${host}`;
  const values = await storage.get([key, 'siteRegionMismatchV1']);
  const value = values[key] ?? values.siteRegionMismatchV1;
  if (typeof value !== 'string' || value.length > 4608) return null;
  try {
    return JSON.parse(value)[0] === host ? value : null;
  } catch {
    return null;
  }
}

export async function rememberMismatch(storage, current) {
  const decision = decideSiteRegion(current);
  if (decision.status !== 'conflict' || !decision.acknowledgement) return false;
  if (typeof current.host !== 'string' || current.host.length > 253) return false;
  await storage.set({ [`siteRegionMismatchV2:${current.host}`]: decision.acknowledgement });
  return true;
}
