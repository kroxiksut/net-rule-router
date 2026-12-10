function canonicalZone(value) {
  if (typeof value !== 'string' || !/^[A-Za-z][A-Za-z0-9_+/-]{0,127}$/u.test(value)) return null;
  try {
    return new Intl.DateTimeFormat('en', { timeZone: value }).resolvedOptions().timeZone;
  } catch {
    return null;
  }
}

export function decideSiteRegion({ host, mode, choice = {}, profile, remembered }) {
  if (mode === 'inherit') return { status: 'inherit' };
  if (!host || profile?.channel !== 'secondary') {
    return { status: mode === 'manual' ? 'manual-unverified' : 'exit-unknown' };
  }
  const baseline = profile.timezone?.state === 'configured' ? canonicalZone(profile.timezone.value) : null;
  const country = profile.country?.state === 'configured' ? profile.country.value : null;
  const chosenZone = canonicalZone(choice.timezone);
  if (choice.timezone && !chosenZone) return { status: 'invalid' };
  if (!baseline) return { status: mode === 'manual' ? 'manual-unverified' : 'timezone-unknown' };
  if (chosenZone && chosenZone !== baseline) {
    const acknowledgement = JSON.stringify([host, profile.channel, baseline, chosenZone,
      country, profile.language?.value ?? null, choice.language ?? null]);
    return { status: mode === 'manual' && remembered === acknowledgement ? 'acknowledged' : 'conflict',
      timezone: baseline, acknowledgement: mode === 'manual' ? acknowledgement : null };
  }
  return { status: mode === 'manual' ? 'consistent' : 'ready', timezone: baseline };
}

export async function savedMismatch(storage) {
  const { siteRegionMismatchV1: value } = await storage.get('siteRegionMismatchV1');
  return typeof value === 'string' && value.length <= 4608 ? value : null;
}

export async function rememberMismatch(storage, current) {
  const decision = decideSiteRegion(current);
  if (decision.status !== 'conflict' || !decision.acknowledgement) return false;
  await storage.set({ siteRegionMismatchV1: decision.acknowledgement });
  return true;
}
