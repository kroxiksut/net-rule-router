import { normalizeHost } from '../controller.js';

export const api = globalThis.browser ?? globalThis.chrome;

export function tr(key, substitutions) {
  return api.i18n.getMessage(key, substitutions) || key;
}

export function localize() {
  document.documentElement.lang = api.i18n.getUILanguage();
  for (const element of document.querySelectorAll('[data-i18n]')) {
    element.textContent = tr(element.dataset.i18n);
  }
  for (const element of document.querySelectorAll('[data-i18n-label]')) {
    element.setAttribute('aria-label', tr(element.dataset.i18nLabel));
  }
  document.title = tr(document.body.dataset.title);
  applyAppearance();
}

export function applyAppearance() {
  const theme = localStorage.getItem('nrr-theme') || 'system';
  const font = localStorage.getItem('nrr-font') || 'system';
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.font = font;
}

export function setNotice(key, tone = 'info') {
  const notice = document.getElementById('notice');
  notice.textContent = tr(key);
  notice.dataset.key = key;
  notice.dataset.tone = tone;
  notice.hidden = false;
}

export function reportError(error) {
  const code = typeof error === 'string' ? error : error?.message;
  const translated = api.i18n.getMessage(`error_${String(code || '').replace(/[^a-zA-Z0-9_]/g, '')}`);
  const notice = document.getElementById('notice');
  notice.textContent = translated || tr('error_generic');
  delete notice.dataset.key;
  notice.dataset.tone = 'error';
  notice.hidden = false;
}

export async function request(message) {
  const reply = await api.runtime.sendMessage(message);
  if (!reply?.ok) throw new Error(reply?.error || 'unavailable');
  return reply;
}

export function normalizedHost(value) {
  return normalizeHost(value.trim());
}

export function originsFor(profile) {
  return [`*://${profile.includeSubdomains ? '*.' : ''}${profile.host}/*`];
}

// Keep request() in the original click handler. This hint only skips a
// redundant prompt. The controller checks the actual grant before writing.
export function siteAccess() {
  let all = false;
  let sequence = 0;
  async function refresh() {
    const ticket = ++sequence;
    try {
      const current = await api.permissions?.contains?.({ origins: ['*://*/*'] });
      if (ticket === sequence) all = current === true;
    } catch {
      if (ticket === sequence) all = false;
    }
  }
  api.permissions?.onRemoved?.addListener(change => {
    if (change.origins?.length) {
      sequence++;
      all = false;
    }
  });
  api.permissions?.onAdded?.addListener(change => {
    if (change.origins?.length) void refresh();
  });
  void refresh();
  return origins => all || api.permissions.request({ origins });
}

export function readProfile(form) {
  return {
    host: normalizedHost(form.elements.host.value),
    includeSubdomains: form.elements.includeSubdomains.checked,
    languageMode: form.elements.languageMode.value,
    language: form.elements.language.value.trim(),
  };
}

export function writeProfile(form, profile) {
  form.elements.host.value = profile.host;
  form.elements.includeSubdomains.checked = profile.includeSubdomains;
  form.elements.languageMode.value = profile.languageMode;
  form.elements.language.value = profile.language || '';
  updateLanguageField(form);
}

export function updateLanguageField(form) {
  const manual = form.elements.languageMode.value === 'manual';
  form.elements.language.disabled = !manual;
  form.elements.language.required = manual;
  if (form.elements.includeSubdomains) form.elements.includeSubdomains.disabled = form.elements.languageMode.value === 'inherit';
  form.dispatchEvent(new Event('nrr-language-update'));
}

export function setBusy(form, busy) {
  form.setAttribute('aria-busy', String(busy));
  for (const button of form.querySelectorAll('button')) button.disabled = busy;
}

export function renderIntegration(integration, reason) {
  const ended = integration === 'unavailable' && reason === 'ended';
  const missingApi = integration === 'unavailable' && reason === 'api-unavailable';
  const status = ended ? 'ended' : missingApi ? 'api_unavailable' : String(integration || 'disconnected').replaceAll('-', '_');
  document.getElementById('connection').textContent = tr(`connection_${status}`);
  const detail = document.getElementById('connection-detail');
  if (detail) detail.textContent = tr(ended ? 'nrr_connection_failure_ended' : `connection_${status}_detail`);
}

export function renderConnection(reply) {
  renderIntegration(reply.integration, reply.nrrConnectionFailure);
  const restart = document.getElementById('restart-extension');
  if (restart) restart.hidden = reply.integration !== 'unavailable' || reply.nrrConnectionFailure !== 'api-unavailable'
    || typeof api.runtime.reload !== 'function';
  const failure = document.getElementById('nrr-connection-failure');
  if (failure) {
    const reason = reply.nrrConnectionFailure;
    const known = ['not-found', 'permission', 'launch', 'exited', 'protocol', 'timeout', 'disconnected'].includes(reason);
    failure.hidden = !known;
    failure.textContent = known ? tr(`nrr_connection_failure_${reason.replaceAll('-', '_')}`) : '';
  }
  const service = document.getElementById('nrr-service-status');
  if (service) {
    const status = ['negotiated', 'unavailable', 'unknown'].includes(reply.nrrServiceStatus)
      ? reply.nrrServiceStatus : 'unknown';
    service.textContent = tr(`nrr_service_${status}`);
    const checkedAt = document.getElementById('nrr-service-checked-at');
    const date = new Date(reply.nrrServiceCheckedAt);
    checkedAt.textContent = typeof reply.nrrServiceCheckedAt === 'number' && Number.isFinite(date.getTime())
      ? tr('nrr_service_checked_at', date.toLocaleString(api.i18n.getUILanguage())) : '';
  }
  const policyRead = document.getElementById('nrr-policy-read-status');
  if (policyRead) {
    const status = reply.nrrPolicyReadStatus;
    policyRead.hidden = reply.integration !== 'host-responded-unverified'
      || !['unsupported', 'unavailable', 'partial', 'ready'].includes(status);
    policyRead.textContent = policyRead.hidden ? '' : tr(`nrr_policy_read_${status}`);
  }
  const report = document.getElementById('nrr-capabilities');
  if (report) {
    const states = reply.nrrCapabilityStates;
    let hasKnownState = false;
    for (const name of ['language', 'timezone', 'webrtc']) {
      const state = states?.[name];
      const known = Boolean(state && state !== 'unknown');
      document.getElementById(`nrr-capability-row-${name}`).hidden = !known;
      document.getElementById(`nrr-capability-${name}`).textContent = known ? tr(`nrr_capability_${state}`) : '';
      hasKnownState ||= known;
    }
    report.hidden = !hasKnownState;
  }
  document.getElementById('pending').hidden = !reply.state.pending;
}

export function renderWebRtc(reply) {
  const state = reply.state.webRtc;
  const restoring = reply.state.pendingWebRtc && !state?.enabled;
  const drift = state?.enabled && !state?.owned;
  const key = !reply.capabilities.webRtc ? 'webrtc_unavailable'
    : restoring ? 'webrtc_removal_pending'
    : drift ? 'webrtc_drift'
    : state?.owned && state.mode === 'public' ? 'webrtc_public_owned'
    : state?.owned ? 'webrtc_owned' : 'webrtc_unchanged';
  const element = document.getElementById('webrtc-state');
  element.textContent = tr(key);
  element.dataset.tone = restoring || drift ? 'warning' : 'info';
}
