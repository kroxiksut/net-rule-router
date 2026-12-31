// Domain-only policies use NRR's exact/suffix and Primary tie-break order.
// Mixed policies may also have service-confirmed names outside this list.
export const REGIONAL_RULE_ID = 20000;
export const SITE_RULE_LIMIT = 512;
export const OPEN_SITE_LIMIT = 16;

// Keep the canonical wire spelling in sync with valid_browser_hostname in
// shared/contracts. NRR accepts underscores in internal DNS labels.
export function validBrowserHost(host) {
  return typeof host === 'string' && host.length > 0 && host.length <= 253
    && host.split('.').every(label => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/u.test(label));
}

export function regionalSelectors(assignments) {
  const selectors = new Map();
  for (const role of ['primary', 'secondary']) {
    for (const rule of assignments[role]) {
      const key = `${rule.kind}:${rule.host}`;
      if (selectors.has(key)) continue;
      const depth = rule.host.split('.').length;
      selectors.set(key, {
        ...rule, role, priority: 10 + depth + (rule.kind === 'exact' ? 1000 : 0),
      });
    }
  }
  return [...selectors.values()];
}

export function regionalPlan(policy) {
  const assignments = policy?.siteRules;
  if (!assignments || !['primary', 'secondary'].includes(assignments.defaultRoute)) return null;
  const configured = field => field?.state === 'configured' ? field.value : null;
  const language = configured(policy.language);
  const timezone = configured(policy.timezone)
    ?? (policy.timezone?.state === 'follow-route' && policy.regionalSnapshot?.state === 'current'
      ? policy.regionalSnapshot.timezone : null);
  return { assignments, language, timezone };
}

// An incomplete list can only decide explicit matches when the service
// proved that none of the omitted rules can override a domain.
export function explicitChannel(host, rules) {
  // A batched decision about a suffix's apex never covers its children.
  if (rules.secondaryDecisions) {
    const index = rules.secondary.findIndex(rule => rule.host === host);
    const role = rules.secondaryDecisions[index];
    return role === 'unknown' ? undefined : role;
  }
  let winner;
  for (const rule of regionalSelectors(rules)) {
    if (rule.host !== host && !(rule.kind === 'suffix' && host.endsWith(`.${rule.host}`))) continue;
    if (!winner || winner.priority < rule.priority) winner = rule;
  }
  return winner?.role;
}

export function regionalLanguageRules(plan, baselineLanguage, hostRegex, resourceTypes) {
  if (!plan?.language) return [];
  const rules = regionalSelectors(plan.assignments);
  if (plan.assignments.defaultRoute !== 'secondary' && !rules.some(rule => rule.role === 'secondary')) return [];
  const selectors = plan.assignments.exactOnly
    ? rules
    : [{ role: plan.assignments.defaultRoute, priority: 2 }, ...rules];
  return selectors.map((rule, index) => {
    const value = rule.role === 'secondary' ? plan.language : baselineLanguage;
    return {
      id: REGIONAL_RULE_ID + index,
      priority: rule.priority,
      action: value ? { type: 'modifyHeaders', requestHeaders: [{ header: 'accept-language', operation: 'set', value }] } : { type: 'allow' },
      condition: {
        regexFilter: rule.host ? hostRegex(rule.host, rule.kind === 'suffix') : '^https?://',
        isUrlFilterCaseSensitive: false, resourceTypes,
      },
    };
  });
}
