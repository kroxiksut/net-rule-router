import { api, tr, localize, applyAppearance, request, reportError, setNotice, readProfile, writeProfile, updateLanguageField, originsFor, renderConnection, renderWebRtc } from './common.js';
import { decideSiteRegion, rememberMismatch, savedMismatch } from '../site-region.js';

localize();
const globalForm = document.getElementById('global-form');
const profileForm = document.getElementById('profile-form');
const webRtcForm = document.getElementById('webrtc-form');
let snapshot;
let busy = false;
let connectionIntent = 0;
let connectionRequest = 0;
let nrrLanguage = null;
const policyPanel = document.getElementById('nrr-secondary-policy');
const useLanguage = document.getElementById('nrr-use-language');
const exitStatus = document.getElementById('nrr-site-exit-status');
const rememberButton = document.getElementById('nrr-remember-mismatch');
const regionComparison = document.getElementById('nrr-region-comparison');
const manualTimezone = document.getElementById('nrr-manual-timezone');
let currentPolicy = null;
let regionSequence = 0;

function currentRegion(remembered) {
  let host;
  try { host = readProfile(profileForm).host; } catch { /* No site selected. */ }
  const saved = snapshot?.profiles.find(item => item.host === host && !item.includeSubdomains);
  const manual = manualTimezone?.value.trim();
  const timezone = manual || (currentPolicy?.timezone.state === 'configured' ? currentPolicy.timezone.value : null);
  return {
    host, mode: manual ? 'manual' : 'follow', profile: currentPolicy,
    choice: { timezone, language: saved?.language }, remembered,
  };
}

async function renderRegion() {
  if (!exitStatus || !rememberButton) return;
  const sequence = ++regionSequence;
  const decision = decideSiteRegion(currentRegion(await savedMismatch(api.storage.local)));
  if (sequence !== regionSequence) return;
  if (regionComparison) regionComparison.hidden = currentPolicy?.channel !== 'secondary';
  const key = decision.status === 'conflict' ? 'nrr_site_exit_conflict'
    : decision.status === 'acknowledged' ? 'nrr_site_exit_acknowledged'
    : decision.status === 'ready' || decision.status === 'consistent' ? 'nrr_site_exit_observed'
    : decision.status === 'invalid' ? 'nrr_site_exit_invalid'
    : 'nrr_site_exit_unknown';
  exitStatus.textContent = tr(key, decision.timezone);
  rememberButton.hidden = !(decision.status === 'conflict' && decision.acknowledgement);
}

rememberButton?.addEventListener('click', async () => {
  try {
    await rememberMismatch(api.storage.local, currentRegion());
    await renderRegion();
  } catch (error) {
    reportError(error);
  }
});
manualTimezone?.addEventListener('input', () => renderRegion().catch(reportError));
profileForm.addEventListener('input', () => renderRegion().catch(reportError));

function renderPolicy(reply) {
  if (!policyPanel || !useLanguage) return;
  const policy = reply.nrrSecondaryPolicy;
  currentPolicy = policy;
  renderRegion().catch(reportError);
  nrrLanguage = policy?.language.state === 'configured' ? policy.language.value : null;
  policyPanel.hidden = !policy;
  useLanguage.hidden = !nrrLanguage;
  document.getElementById('nrr-policy-language').textContent =
    nrrLanguage ? tr('nrr_policy_language', nrrLanguage) : tr('nrr_policy_language_unresolved');
  document.getElementById('nrr-policy-timezone').textContent = policy?.timezone.state === 'configured'
    ? tr('nrr_policy_timezone_unavailable', policy.timezone.value) : '';
  const country = document.getElementById('nrr-policy-country');
  if (country) country.textContent = policy?.country?.state === 'configured'
    ? tr('nrr_policy_country_manual', policy.country.value) : '';
}

useLanguage?.addEventListener('click', () => {
  if (!nrrLanguage || busy) return;
  profileForm.elements.languageMode.value = 'manual';
  profileForm.elements.language.value = nrrLanguage;
  updateLanguageField(profileForm);
  profileForm.elements.host.focus();
});

function setBusy(value) {
  busy = value;
  document.querySelector('main').setAttribute('aria-busy', String(value));
  for (const button of document.querySelectorAll('form button, #profile-list button')) button.disabled = value;
}

function renderProfiles() {
  const list = document.getElementById('profile-list');
  list.replaceChildren();
  document.getElementById('empty-profiles').hidden = snapshot.profiles.length > 0;
  for (const profile of snapshot.profiles) {
    const item = document.createElement('li');
    const description = document.createElement('div');
    const host = document.createElement('strong');
    host.textContent = profile.host;
    const scope = document.createElement('span');
    scope.textContent = tr(profile.includeSubdomains ? 'list_subdomains' : 'list_exact');
    const mode = document.createElement('span');
    mode.textContent = profile.languageMode === 'manual' ? tr('list_manual', profile.language) : tr(profile.languageMode === 'inherit' ? 'mode_global_inherit' : `mode_${profile.languageMode}`);
    description.append(host, scope, mode);
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.textContent = tr('edit');
    edit.setAttribute('aria-label', tr('edit_host', profile.host));
    edit.addEventListener('click', () => {
      writeProfile(profileForm, profile);
      renderRegion().catch(reportError);
      profileForm.elements.host.focus();
      profileForm.scrollIntoView({ block: 'center' });
    });
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.textContent = tr('restore_inheritance');
    remove.setAttribute('aria-label', tr('inherit_host', profile.host));
    remove.addEventListener('click', () => deleteProfile(profile.host));
    item.append(description, edit, remove);
    list.append(item);
  }
}

async function refresh() {
  const sequence = connectionRequest;
  const reply = await request({ type: 'getState' });
  snapshot = reply.state;
  if (sequence === connectionRequest) {
    renderConnection(reply);
    renderPolicy(reply);
  }
  else document.getElementById('pending').hidden = !snapshot.pending;
  globalForm.elements.languageMode.value = snapshot.global.languageMode;
  globalForm.elements.language.value = snapshot.global.language || '';
  updateLanguageField(globalForm);
  const webRtcSupported = reply.capabilities.webRtc;
  renderWebRtc(reply);
  webRtcForm.hidden = !webRtcSupported;
  document.getElementById('webrtc-restore').hidden = !(snapshot.webRtc?.enabled || snapshot.webRtc?.owned);
  renderProfiles();
}

async function finishMutation(message, successKey) {
  try {
    await request({ ...message, baseRevision: snapshot.revision, confirmed: true });
  } catch (error) {
    await refresh().catch(() => {});
    throw error;
  }
  await refresh();
  setNotice(successKey, 'success');
}

async function refreshConnection() {
  const sequence = ++connectionRequest;
  const reply = await request({ type: 'getIntegration' });
  if (sequence === connectionRequest) {
    renderConnection({ ...reply, state: snapshot });
    renderPolicy(reply);
  }
}

document.getElementById('connect-nrr').addEventListener('click', async event => {
  const button = event.currentTarget;
  if (!snapshot || button.disabled) return;
  const intent = ++connectionIntent;
  button.disabled = true;
  try {
    const reservation = request({ type: 'beginConnectNrr', confirmed: true })
      .then(reply => ({ intent: reply.intent }), error => ({ error }));
    if (!await api.permissions.request({ permissions: ['nativeMessaging'] })) throw new Error('permission_denied');
    const reserved = await reservation;
    if (reserved.error) throw reserved.error;
    if (intent !== connectionIntent) return;
    connectionRequest += 1;
    renderConnection({ integration: 'connecting', state: snapshot });
    renderPolicy({});
    await request({ type: 'connectNrr', confirmed: true, intent: reserved.intent });
    await refreshConnection();
  } catch (error) {
    await refreshConnection().catch(() => {});
    reportError(error);
  } finally {
    button.disabled = false;
  }
});

document.getElementById('disconnect-nrr').addEventListener('click', async () => {
  connectionIntent += 1;
  try {
    await request({ type: 'disconnectNrr', confirmed: true });
    await refreshConnection();
  } catch (error) {
    reportError(error);
  }
});

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && snapshot) refreshConnection().catch(() => {});
});
setInterval(() => {
  if (!document.hidden && snapshot) return refreshConnection().catch(() => {});
}, 3000);

globalForm.elements.languageMode.addEventListener('change', () => updateLanguageField(globalForm));
profileForm.elements.languageMode.addEventListener('change', () => updateLanguageField(profileForm));
profileForm.addEventListener('reset', () => {
  queueMicrotask(() => updateLanguageField(profileForm));
});

globalForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || !snapshot) return;
  setBusy(true);
  try {
    const global = { languageMode: globalForm.elements.languageMode.value, language: globalForm.elements.language.value.trim() };
    if (global.languageMode === 'manual') {
      if (!await api.permissions.request({ origins: ['*://*/*'] })) throw new Error('permission_denied');
    }
    await finishMutation({ type: 'saveGlobal', global }, 'saved_reload');
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
});

profileForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || !snapshot) return;
  setBusy(true);
  try {
    const profile = readProfile(profileForm);
    if (profile.languageMode === 'manual') {
      if (!await api.permissions.request({ origins: originsFor(profile) })) throw new Error('permission_denied');
    }
    const inherited = profile.languageMode === 'inherit';
    await finishMutation(inherited ? { type: 'deleteProfile', host: profile.host } : { type: 'saveProfile', profile }, inherited ? 'inherited_reload' : 'saved_reload');
    profileForm.reset();
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
});

async function deleteProfile(host) {
  if (busy || !snapshot || !globalThis.confirm(tr('inherit_confirm'))) return;
  setBusy(true);
  try {
    await finishMutation({ type: 'deleteProfile', host }, 'inherited_reload');
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
}

webRtcForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || !snapshot) return;
  if (!webRtcForm.elements.acknowledge.checked) {
    setNotice('webrtc_confirm_required', 'warning');
    webRtcForm.elements.acknowledge.focus();
    return;
  }
  setBusy(true);
  try {
    if (!await api.permissions.request({ permissions: ['privacy'] })) throw new Error('permission_denied');
    await finishMutation({ type: 'setWebRtc', enabled: true }, 'webrtc_saved');
    webRtcForm.elements.acknowledge.checked = false;
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
});

document.getElementById('webrtc-restore').addEventListener('click', async () => {
  if (busy || !snapshot) return;
  setBusy(true);
  try {
    await finishMutation({ type: 'setWebRtc', enabled: false }, 'webrtc_restored');
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
});

for (const id of ['theme', 'font']) {
  const select = document.getElementById(id);
  select.value = localStorage.getItem(`nrr-${id}`) || 'system';
  select.addEventListener('change', () => {
    localStorage.setItem(`nrr-${id}`, select.value);
    applyAppearance();
  });
}

updateLanguageField(profileForm);
refresh().catch(error => {
  reportError(error);
  setBusy(true);
});
