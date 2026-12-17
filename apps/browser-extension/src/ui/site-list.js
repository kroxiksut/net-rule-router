// Display only. The assigned channel never changes a browser rule here.
export function siteRows(profiles, assignments) {
  const rows = new Map(profiles.map(profile => [
    profile.host, { host: profile.host, profile, channels: [] },
  ]));
  for (const channel of ['primary', 'secondary']) {
    for (const host of assignments?.[channel] ?? []) {
      if (!rows.has(host)) rows.set(host, { host, profile: null, channels: [] });
      const row = rows.get(host);
      if (!row.channels.includes(channel)) row.channels.push(channel);
    }
  }
  return [...rows.values()].sort((a, b) => a.host.localeCompare(b.host));
}

export function filterSites(rows, source, search) {
  const query = search.trim().toLowerCase();
  return rows.filter(row => row.host.includes(query) && (source === 'all'
    || (source === 'local' ? row.profile !== null : row.channels.includes(source))));
}
