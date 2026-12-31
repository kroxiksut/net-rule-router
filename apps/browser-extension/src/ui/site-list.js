import { explicitChannel } from '../regional-profile.js';

// Language rules are installed together. While the update is pending, the
// previous rules may still affect any site, including a newly paused one.
export function pausePending(state, host) {
  return Boolean(state.pendingLanguage || state.pendingTimezones?.includes(host));
}

// Never infer a default from a partial list.
export function assignedChannel(host, reply) {
  const rules = reply.nrrSecondaryPolicy?.siteRules;
  if (!rules || reply.integration !== 'host-responded-unverified'
      || reply.nrrServiceStatus !== 'negotiated') return 'unknown';
  if (rules.omitted || !['primary', 'secondary'].includes(rules.defaultRoute)) {
    const channel = (rules.explicitDomains || rules.secondaryDecisions) && explicitChannel(host, rules);
    if (channel) return channel;
    return ['primary', 'secondary'].includes(reply.siteDecision) ? reply.siteDecision : 'unknown';
  }
  return explicitChannel(host, rules) ?? rules.defaultRoute;
}

// Display only. The assigned channel never changes a browser rule here.
export function siteRows(profiles, assignments, namedProfiles = [], pausedProfiles = [], temporarySites = []) {
  const local = [...profiles, ...pausedProfiles];
  const paused = new Set(pausedProfiles.map(profile => profile.host));
  const rows = new Map(local.map(profile => [
    profile.host, { host: profile.host, profile, channels: [], ...(paused.has(profile.host) && { paused: true }) },
  ]));
  for (const temporary of temporarySites) {
    if (!rows.has(temporary.host)) rows.set(temporary.host, { host: temporary.host, profile: null, channels: [] });
    rows.get(temporary.host).temporary = temporary;
  }
  for (const channel of ['primary', 'secondary']) {
    for (const rule of assignments?.[channel] ?? []) {
      const host = rule.kind === 'suffix' ? `*.${rule.host}` : rule.host;
      if (!rows.has(host)) rows.set(host, { host, profile: null, channels: [] });
      const row = rows.get(host);
      if (!row.channels.includes(channel)) row.channels.push(channel);
    }
  }
  for (const row of rows.values()) {
    const { host, profile, temporary } = row;
    if (!profile && !temporary) continue;
    if (profile?.namedProfileId) row.profileName = namedProfiles.find(item => item.id === profile.namedProfileId)?.name;
    if (row.channels.length) continue;
    let best = 0;
    for (const channel of ['primary', 'secondary']) {
      for (const rule of assignments?.[channel] ?? []) {
        if (rule.kind !== 'suffix'
            || (host !== rule.host && !host.endsWith(`.${rule.host}`))) continue;
        if (rule.host.length > best) row.channels = [];
        if (rule.host.length >= best && !row.channels.includes(channel)) row.channels.push(channel);
        best = Math.max(best, rule.host.length);
      }
    }
  }
  return [...rows.values()].sort((a, b) => a.host.localeCompare(b.host));
}

export function filterSites(rows, source, search) {
  const query = search.trim().toLowerCase();
  return rows.filter(row => (row.host.includes(query) || row.profileName?.toLowerCase().includes(query)
    || row.profile?.timezone?.toLowerCase().includes(query)
    || row.temporary?.timezone?.toLowerCase().includes(query)
    || (row.temporary?.languageMode === 'manual' && row.temporary.language.toLowerCase().includes(query))
    || (row.profile?.languageMode === 'manual' && row.profile.language.toLowerCase().includes(query))) && (source === 'all'
    || (source === 'local' ? row.profile !== null || row.temporary : source === 'paused' ? row.paused : row.channels.includes(source))));
}
