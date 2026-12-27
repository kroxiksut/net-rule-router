import { regionalSelectors } from '../regional-profile.js';

// A mixed projection is incomplete even if an exact domain is present.
export function assignedChannel(host, reply) {
  const rules = reply.nrrSecondaryPolicy?.siteRules;
  if (!rules || reply.integration !== 'host-responded-unverified'
      || reply.nrrServiceStatus !== 'negotiated') return 'unknown';
  if (rules.omitted || !['primary', 'secondary'].includes(rules.defaultRoute)) {
    return ['primary', 'secondary'].includes(reply.siteDecision) ? reply.siteDecision : 'unknown';
  }
  let winner;
  for (const rule of regionalSelectors(rules)) {
    if (rule.host !== host && !(rule.kind === 'suffix' && host.endsWith(`.${rule.host}`))) continue;
    if (!winner || winner.priority < rule.priority) winner = rule;
  }
  return winner?.role ?? rules.defaultRoute;
}

// Display only. The assigned channel never changes a browser rule here.
export function siteRows(profiles, assignments) {
  const rows = new Map(profiles.map(profile => [
    profile.host, { host: profile.host, profile, channels: [] },
  ]));
  for (const channel of ['primary', 'secondary']) {
    for (const rule of assignments?.[channel] ?? []) {
      const host = rule.kind === 'suffix' ? `*.${rule.host}` : rule.host;
      if (!rows.has(host)) rows.set(host, { host, profile: null, channels: [] });
      const row = rows.get(host);
      if (!row.channels.includes(channel)) row.channels.push(channel);
    }
  }
  for (const profile of profiles) {
    const row = rows.get(profile.host);
    if (row.channels.length) continue;
    let best = 0;
    for (const channel of ['primary', 'secondary']) {
      for (const rule of assignments?.[channel] ?? []) {
        if (rule.kind !== 'suffix'
            || (profile.host !== rule.host && !profile.host.endsWith(`.${rule.host}`))) continue;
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
  return rows.filter(row => (row.host.includes(query) || row.profile?.timezone?.toLowerCase().includes(query)
    || (row.profile?.languageMode === 'manual' && row.profile.language.toLowerCase().includes(query))) && (source === 'all'
    || (source === 'local' ? row.profile !== null : row.channels.includes(source))));
}
