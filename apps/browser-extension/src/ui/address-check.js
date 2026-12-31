import { api, request, tr } from './common.js';
import { languageName } from './language-picker.js';
import { previewHostname, previewSite } from './site-summary.js';

export function setupAddressCheck(editSite) {
  const form = document.getElementById('address-check-form');
  const input = document.getElementById('address-check-input');
  const result = document.getElementById('address-check-result');
  const status = document.getElementById('address-check-status');
  const edit = document.getElementById('address-check-edit');
  let sequence = 0;
  let checkedHost;

  function clearResult() {
    sequence++;
    checkedHost = undefined;
    result.hidden = true;
    status.hidden = true;
  }

  function describe(field, host, isLanguage) {
    const value = field.value ? isLanguage ? languageName(field.value) : field.value : tr('mode_system');
    let source;
    if (field.source === 'temporary') source = tr('temporary_site_create');
    else if (field.sourceHost && field.sourceHost !== host) source = tr('popup_summary_inherited', field.sourceHost);
    else if (field.sourceHost) source = tr('site_local_override');
    else if (field.source === 'global') source = tr('global_profile');
    else if (field.source === 'regional') source = tr('popup_summary_regional');
    if (field.source === 'route') source = [source, tr('sites_secondary')].filter(Boolean).join(' · ');
    return [value, source].filter(Boolean).join(' · ');
  }

  input.addEventListener('input', clearResult);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    clearResult();
    const ticket = sequence;
    try {
      const host = previewHostname(input.value);
      // The background getState handler only reads cached site decisions.
      // Keep the full URL here. Pass only the normalized host, with no writes.
      const reply = await request({ type: 'getState', hostname: host });
      if (ticket !== sequence) return;
      const { current, inherited, hasException, needsDecision } = previewSite(host, reply);
      const needsUpdate = current.needsRegionalNameCheck && await Promise.resolve()
        .then(() => api.permissions.contains({ origins: ['*://*/*'], permissions: ['nativeMessaging'] }))
        .catch(() => false);
      if (ticket !== sequence) return;
      document.getElementById('address-check-host').textContent = host;
      document.getElementById('address-check-channel').textContent = tr(current.role === 'unknown'
        ? 'popup_summary_unknown' : `sites_${current.role}`);
      for (const [prefix, summary] of [['address-check', current], ['address-inherited', inherited]]) {
        document.getElementById(`${prefix}-language`).textContent = describe(summary.language, host, true);
        document.getElementById(`${prefix}-timezone`).textContent = describe(summary.timezone, host, false);
      }
      document.getElementById('address-inherited').hidden = !hasException;
      const zoneLimited = current.timezone.value && current.timezone.status === 'unavailable';
      const missingLists = reply.nrrServiceStatus === 'negotiated' && reply.nrrSecondaryPolicy
        && !reply.nrrSecondaryPolicy.siteRules;
      const explanation = needsUpdate ? 'regional_site_check_update'
        : needsDecision ? 'address_check_needs_nrr'
        : missingLists ? 'address_check_missing_rules' : zoneLimited ? 'popup_summary_unavailable' : '';
      status.textContent = explanation ? tr(explanation) : '';
      status.hidden = !explanation;
      result.hidden = false;
      checkedHost = host;
    } catch (error) {
      if (ticket !== sequence) return;
      status.textContent = tr(error.message === 'invalid_host' ? 'address_check_invalid' : 'address_check_failed');
      status.hidden = false;
    }
  });
  edit.addEventListener('click', () => {
    if (checkedHost) editSite(checkedHost);
  });

  return {
    open(value) {
      const details = document.getElementById('address-check');
      details.open = true;
      input.value = typeof value === 'string' ? value.slice(0, 2048) : '';
      input.focus();
      details.scrollIntoView({ block: 'nearest' });
    },
  };
}
