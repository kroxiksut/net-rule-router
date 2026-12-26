import { api, tr, localize, applyAppearance, request, reportError, setNotice, normalizedHost, readProfile, writeProfile, updateLanguageField, originsFor, renderConnection, renderWebRtc } from './common.js';
import { decideSiteRegion, rememberMismatch, savedMismatch } from '../site-region.js';
import { languageName, setupLanguagePicker } from './language-picker.js';
import { filterSites, siteRows } from './site-list.js';
import { availableUserScripts } from '../site-timezone.js';

localize();
const globalForm = document.getElementById('global-form');
const profileForm = document.getElementById('profile-form');
const webRtcForm = document.getElementById('webrtc-form');
const addProfile = document.getElementById('add-profile');
const profileSearch = document.getElementById('profile-search');
const profileFilter = document.getElementById('profile-filter');
const timezoneForm = document.getElementById('site-timezone-form');
const copyTimezone = document.getElementById('copy-nrr-timezone');
const timezoneStatus = document.getElementById('site-timezone-status');
const timezonePanel = document.getElementById('site-timezone-panel');
const timezonePermission = document.getElementById('site-timezone-permission');
const timezonePermissionHelp = document.getElementById('site-timezone-permission-help');
const timezonePermissionUrl = document.getElementById('timezone-permissions-url');
const timezoneSupported = Boolean(api.runtime.getManifest?.().permissions?.includes('userScripts'));
const regionalToggle = document.getElementById('regional-profile-toggle');
timezonePanel.hidden = !timezoneSupported;
let permissionCheck = 0;

async function refreshTimezonePermission() {
  if (!timezoneSupported) return;
  const sequence = ++permissionCheck;
  let allowed = false;
  try {
    const scripts = availableUserScripts(api);
    if (scripts) {
      await scripts.getScripts();
      allowed = true;
    }
  } catch {
    // The browser can revoke the permission while the options page is open.
  }
  if (sequence !== permissionCheck) return;
  const statusKey = allowed ? 'site_timezone_permission_on' : 'site_timezone_permission_off';
  timezonePermission.textContent = tr(statusKey);
  timezonePermissionHelp.hidden = allowed;
  document.getElementById('timezone-capability').textContent = tr(statusKey);
  return allowed;
}

document.getElementById('open-timezone-permissions').addEventListener('click', async () => {
  const isEdge = /\bEdg\//u.test(navigator.userAgent)
    || navigator.userAgentData?.brands?.some(entry => entry.brand === 'Microsoft Edge');
  const url = `${isEdge ? 'edge' : 'chrome'}://extensions/?id=${api.runtime.id}`;
  try {
    await api.tabs.create({ url });
  } catch {
    timezonePermissionUrl.hidden = false;
    timezonePermissionUrl.value = url;
    timezonePermissionUrl.select();
  }
});
let assignments = null;
let assignmentsCurrent = false;
let editorReturnFocus = null;
setupLanguagePicker(globalForm);
setupLanguagePicker(profileForm);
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
let lastNrrTimezone = null;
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
  const current = currentRegion();
  const decision = decideSiteRegion({ ...current, remembered: await savedMismatch(api.storage.local, current.host) });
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
  const enabled = snapshot?.regionalEnabled === true;
  const canEnable = Boolean(policy?.siteRules);
  const needsConsent = enabled && canEnable && !policy.siteRules.defaultRoute && !snapshot.regionalHostConsent;
  regionalToggle.textContent = tr(needsConsent ? 'regional_profile_confirm_sites'
    : enabled ? 'regional_profile_disable' : 'regional_profile_enable');
  const regionalStatus = reply.regionalStatus ?? 'off';
  document.getElementById('regional-profile-status').textContent = tr(
    needsConsent ? 'regional_profile_confirm_sites_help'
      : regionalStatus === 'off' && !canEnable
      ? 'regional_profile_unavailable' : `regional_profile_${regionalStatus}`);
  assignmentsCurrent = Boolean(policy?.siteRules);
  if (assignmentsCurrent) assignments = policy.siteRules;
  if (reply.integration === 'disconnected') assignments = null;
  currentPolicy = policy;
  updateRegionalToggle();
  const routeAvailable = policy?.language?.state === 'configured'
    && typeof policy.language.value === 'string' && policy.language.value.length > 0;
  const siteRoute = profileForm.elements.languageMode.querySelector('option[value="route"]');
  siteRoute.disabled = !routeAvailable;
  siteRoute.textContent = tr(routeAvailable ? 'mode_route' : 'mode_route_unavailable');
  renderRegion().catch(reportError);
  nrrLanguage = policy?.language.state === 'configured' ? policy.language.value : null;
  policyPanel.hidden = !policy;
  useLanguage.hidden = !nrrLanguage;
  document.getElementById('nrr-policy-language').textContent =
    nrrLanguage ? tr('nrr_policy_language', nrrLanguage) : tr('nrr_policy_language_unresolved');
  const timezone = policy?.timezone.state === 'configured' ? policy.timezone.value : null;
  if (policy) lastNrrTimezone = timezone;
  document.getElementById('nrr-policy-timezone').textContent =
    timezone ? tr('nrr_policy_timezone_received', timezone) : '';
  copyTimezone.hidden = !lastNrrTimezone;
  const timezoneSource = document.getElementById('site-timezone-nrr');
  timezoneSource.hidden = !lastNrrTimezone;
  timezoneSource.textContent = lastNrrTimezone
    ? tr(timezone ? 'nrr_policy_timezone_received' : 'site_timezone_last_received', lastNrrTimezone)
    : '';
  const country = document.getElementById('nrr-policy-country');
  if (country) country.textContent = policy?.country?.state === 'configured'
    ? tr('nrr_policy_country_manual', policy.country.value) : '';
  const observation = document.getElementById('nrr-regional-snapshot');
  if (observation) {
    const observed = policy?.regionalSnapshot;
    observation.textContent = observed
      ? tr(observed.state === 'current' ? 'nrr_regional_snapshot_current' : 'nrr_regional_snapshot_stale', [
        observed.country || '—', observed.timezone || '—', observed.provider, observed.ip,
      ])
      : '';
  }
}

copyTimezone.addEventListener('click', () => {
  if (!lastNrrTimezone || busy) return;
  const field = timezoneForm.elements.timezone;
  field.value = lastNrrTimezone;
  field.focus();
  timezoneStatus.textContent = tr('site_timezone_copied', lastNrrTimezone);
});

timezoneForm.addEventListener('input', () => { timezoneStatus.textContent = ''; });

async function changeTimezone(mode) {
  if (busy || !snapshot) return;
  setBusy(true);
  timezoneStatus.textContent = '';
  try {
    const host = normalizedHost(timezoneForm.elements.host.value);
    const timezone = timezoneForm.elements.timezone.value.trim();
    if (mode === 'manual') {
      if (!timezone) throw new Error('invalid_timezone');
      if (!availableUserScripts(api)) throw new Error('timezone_permission_required');
      if (!await api.permissions.request({ origins: originsFor({ host, includeSubdomains: false }) })) {
        throw new Error('permission_denied');
      }
    }
    await request({ type: 'setSiteTimezone', mode, host, timezone, confirmed: true, baseRevision: snapshot.revision });
    if (mode === 'inherit') timezoneForm.elements.timezone.value = '';
    timezoneStatus.textContent = tr(mode === 'inherit' ? 'site_timezone_restored' : 'site_timezone_saved');
  } catch (error) {
    const key = `error_${String(error?.message ?? '').replace(/[^a-zA-Z0-9_]/g, '')}`;
    timezoneStatus.textContent = api.i18n.getMessage(key) || tr('error_generic');
  } finally {
    setBusy(false);
  }
}

timezoneForm.addEventListener('submit', event => { event.preventDefault(); void changeTimezone('manual'); });
document.getElementById('restore-site-timezone').addEventListener('click', () => changeTimezone('inherit'));

const editSiteTimezone = document.getElementById('edit-site-timezone');
editSiteTimezone.hidden = !timezoneSupported;
editSiteTimezone.addEventListener('click', () => {
  try {
    const host = normalizedHost(profileForm.elements.host.value);
    if (timezoneForm.elements.host.value !== host) {
      timezoneForm.elements.timezone.value = '';
      timezoneStatus.textContent = '';
    }
    timezoneForm.elements.host.value = host;
    timezonePanel.open = true;
    timezoneForm.elements.timezone.focus();
  } catch (error) {
    reportError(error);
    profileForm.elements.host.focus();
  }
});

useLanguage?.addEventListener('click', () => {
  if (!nrrLanguage || busy) return;
  const language = nrrLanguage;
  const copyToEditor = () => {
    if (busy) return;
    if (profileForm.hidden) openEditor(null, addProfile);
    profileForm.elements.languageMode.value = 'manual';
    profileForm.elements.language.value = language;
    updateLanguageField(profileForm);
    profileForm.elements[profileForm.elements.host.readOnly ? 'languageChoice' : 'host'].focus();
  };
  if (location.hash === '#site-profiles') copyToEditor();
  else {
    window.addEventListener('hashchange', () => requestAnimationFrame(copyToEditor), { once: true });
    location.hash = 'site-profiles';
  }
});

function updateRegionalToggle() {
  regionalToggle.disabled = busy || !snapshot || (!snapshot.regionalEnabled && !currentPolicy?.siteRules);
}

function setBusy(value) {
  busy = value;
  document.querySelector('main').setAttribute('aria-busy', String(value));
  for (const button of document.querySelectorAll('form button, #profile-list button, #add-profile')) button.disabled = value;
  updateRegionalToggle();
}

function renderProfiles() {
  const list = document.getElementById('profile-list');
  list.replaceChildren();
  const rows = siteRows(snapshot.profiles, assignments);
  const filter = profileFilter.value || 'all';
  const unavailable = !assignments && ['primary', 'secondary'].includes(filter);
  const matches = filterSites(rows, filter, profileSearch.value);
  const status = document.getElementById('site-assignments-status');
  status.hidden = Boolean(assignments && assignmentsCurrent && !assignments.omitted);
  status.textContent = tr(!assignments ? 'sites_assignments_unavailable'
    : !assignmentsCurrent ? 'sites_assignments_stale' : 'sites_assignments_partial', String(assignments?.omitted ?? 0));
  document.getElementById('empty-profiles').hidden = unavailable || rows.length > 0;
  document.getElementById('no-profile-matches').hidden = unavailable || rows.length === 0 || matches.length > 0;
  for (const row of matches) {
    const { host: hostname, profile, channels } = row;
    const item = document.createElement('li');
    const description = document.createElement('div');
    const host = document.createElement('strong');
    host.textContent = hostname;
    const sources = document.createElement('span');
    sources.textContent = [
      ...channels.map(channel => tr(`sites_${channel}`)),
      ...(profile ? [tr('site_local_override'), tr(profile.includeSubdomains ? 'list_subdomains' : 'list_exact')] : []),
    ].join(' · ');
    description.append(host, sources);
    if (profile) {
      const mode = document.createElement('span');
      mode.textContent = profile.languageMode === 'manual' ? tr('list_manual', languageName(profile.language))
        : tr(`mode_${profile.languageMode}`);
      description.append(mode);
    }
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.disabled = busy;
    const suffix = hostname.startsWith('*.');
    edit.textContent = tr(suffix ? 'sites_choose_host' : profile ? 'edit' : 'add_site_override');
    edit.setAttribute('aria-label', tr('edit_host', hostname));
    edit.addEventListener('click', () => {
      openEditor(profile, edit, suffix ? hostname.slice(2) : hostname, !suffix);
    });
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.disabled = busy;
    remove.textContent = tr('restore_inheritance');
    remove.setAttribute('aria-label', tr('inherit_host', hostname));
    remove.hidden = !profile;
    remove.addEventListener('click', () => deleteProfile(hostname));
    item.append(description, edit, remove);
    list.append(item);
  }
}

function openEditor(profile, trigger, hostname = profile?.host ?? '', lockHost = Boolean(hostname)) {
  if (busy || !snapshot || !profileForm.hidden) return;
  editorReturnFocus = trigger;
  const host = profileForm.elements.host;
  host.readOnly = lockHost;
  writeProfile(profileForm, profile ?? { host: hostname, languageMode: 'manual', language: '', includeSubdomains: false });
  document.getElementById('site-editor-title').textContent = tr(profile ? 'edit_host' : 'add_site_profile', profile?.host);
  profileForm.hidden = false;
  addProfile.setAttribute('aria-expanded', 'true');
  renderRegion().catch(reportError);
  (lockHost ? profileForm.elements.languageMode : host).focus();
}

function closeEditor() {
  profileForm.hidden = true;
  profileForm.reset();
  addProfile.setAttribute('aria-expanded', 'false');
  (editorReturnFocus?.isConnected ? editorReturnFocus : addProfile).focus();
  editorReturnFocus = null;
}

addProfile.addEventListener('click', () => openEditor(null, addProfile));
document.getElementById('cancel-profile').addEventListener('click', closeEditor);
profileSearch.addEventListener('input', () => { if (snapshot) renderProfiles(); });
profileFilter.addEventListener('change', () => { if (snapshot) renderProfiles(); });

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
  globalForm.elements.languageMode.querySelector('option[value="route"]').hidden = snapshot.global.languageMode !== 'route';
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

regionalToggle.addEventListener('click', async () => {
  if (!snapshot || busy || regionalToggle.disabled) return;
  const enabled = !snapshot.regionalEnabled
    || Boolean(currentPolicy?.siteRules && !currentPolicy.siteRules.defaultRoute && !snapshot.regionalHostConsent);
  setBusy(true);
  try {
    if (enabled && !await api.permissions.request({ origins: ['*://*/*'] })) {
      throw new Error('permission_denied');
    }
    await finishMutation({ type: 'setRegionalProfile', enabled }, 'saved_reload');
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
});

async function refreshConnection() {
  const sequence = ++connectionRequest;
  const reply = await request({ type: 'getIntegration' });
  if (sequence === connectionRequest) {
    const previous = assignments;
    const wasCurrent = assignmentsCurrent;
    renderConnection({ ...reply, state: snapshot });
    renderPolicy(reply);
    if (wasCurrent !== assignmentsCurrent
        || JSON.stringify(previous) !== JSON.stringify(assignments)) renderProfiles();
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
    const reply = await request({ type: 'disconnectNrr', confirmed: true });
    if (reply.regionalState && snapshot) Object.assign(snapshot, reply.regionalState);
    lastNrrTimezone = null;
    renderPolicy({});
    await refreshConnection();
  } catch (error) {
    reportError(error);
  }
});

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    void refreshTimezonePermission();
    if (snapshot) refreshConnection().catch(() => {});
  }
});
setInterval(() => {
  if (!document.hidden) {
    void refreshTimezonePermission();
    if (snapshot) return refreshConnection().catch(() => {});
  }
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
    if (!profileForm.elements.host.readOnly && snapshot.profiles.some(item => item.host === profile.host)) {
      throw new Error('profile_exists');
    }
    if (profile.languageMode === 'manual') {
      if (!await api.permissions.request({ origins: originsFor(profile) })) throw new Error('permission_denied');
    }
    const inherited = profile.languageMode === 'inherit';
    await finishMutation(inherited ? { type: 'deleteProfile', host: profile.host } : { type: 'saveProfile', profile }, inherited ? 'inherited_reload' : 'saved_reload');
    closeEditor();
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
void refreshTimezonePermission();
refresh().catch(error => {
  reportError(error);
  setBusy(true);
});
