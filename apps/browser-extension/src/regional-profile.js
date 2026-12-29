// Domain-only policies use NRR's exact/suffix and Primary tie-break order.
// Mixed policies enter as exact hosts decided by the service.
export const REGIONAL_RULE_ID = 20000;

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
