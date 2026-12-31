import { api, tr, localize, applyAppearance, request, reportError, setNotice, readProfile, writeProfile, updateLanguageField, originsFor, siteAccess, renderConnection, renderWebRtc } from './common.js';
import { decideSiteRegion, policyTimezone, rememberMismatch, savedMismatch } from '../site-region.js';
import { languageName, setupLanguagePicker } from './language-picker.js';
import { filterSites, pausePending, siteRows } from './site-list.js';
import { timezoneScripts, usesPackagedTimezones, normalizeTimezone, hasTimezoneOverride } from '../site-timezone.js';
import { normalizeHost } from '../controller.js';
import { siteSummary } from './site-summary.js';
import { setupTimezonePicker, timezonePreview } from './timezone-picker.js';
import { setupAddressCheck } from './address-check.js';
import { setupProfileTransfer } from './profile-transfer.js';
import { setupNamedProfiles } from './named-profiles.js';
import { setupNamedTransfer } from './named-transfer.js';
import { activeTemporarySites, TEMPORARY_SITE_DURATIONS } from '../temporary-sites.js';
import { onlyTemporaryExpiry } from './expiry-refresh.js';

localize();
const requestSites = siteAccess();
document.getElementById('extension-version').textContent = api.runtime.getManifest().version;
const globalForm = document.getElementById('global-form');
const profileForm = document.getElementById('profile-form');
const webRtcForm = document.getElementById('webrtc-form');
const webRtcMode = document.getElementById('webrtc-mode');
const allowRemoval = document.getElementById('webrtc-allow-removal');
const releaseWebRtc = document.getElementById('webrtc-release');
const privacyWait = document.getElementById('webrtc-permission-wait');
const addProfile = document.getElementById('add-profile');
const profileSearch = document.getElementById('profile-search');
const profileFilter = document.getElementById('profile-filter');
const zoneInput = document.getElementById('site-timezone-value');
const zoneMode = document.getElementById('site-timezone-mode');
const siteDuration = document.getElementById('site-duration');
const resetZone = document.getElementById('restore-site-timezone');
const zoneClock = document.getElementById('timezone-clock');
setupTimezonePicker(zoneInput, document.getElementById('timezone-choices'));
const copyTimezone = document.getElementById('copy-nrr-timezone');
const timezoneStatus = document.getElementById('site-timezone-status');
const timezonePermission = document.getElementById('site-timezone-permission');
const timezoneSupported = usesPackagedTimezones(api);
const regionalToggle = document.getElementById('regional-profile-toggle');
const regionalZones = document.getElementById('regional-zone-consent');
const siteExtended = document.getElementById('site-extended-timezone');
const regionalExtended = document.getElementById('regional-extended-timezone');
const saveCoverage = document.getElementById('regional-save-coverage');
let coverageRevision;
zoneInput.disabled = !timezoneSupported;
if (!timezoneSupported) timezonePermission.textContent = tr('timezone_unavailable');
let permissionCheck = 0;

async function refreshTimezonePermission() {
  if (!timezoneSupported) return;
  const sequence = ++permissionCheck;
  let allowed = false;
  try {
    const scripts = timezoneScripts(api);
    if (scripts) {
      await scripts.getScripts();
      allowed = true;
    }
  } catch {
    // The browser can revoke the permission while the options page is open.
  }
  if (sequence !== permissionCheck) return;
  const statusKey = allowed ? 'site_timezone_packaged' : 'error_timezone_packaged_unavailable';
  const nrrTimezoneApplication = document.getElementById('nrr-policy-timezone-application');
  nrrTimezoneApplication.hidden = allowed;
  nrrTimezoneApplication.textContent = allowed ? '' : tr(statusKey);
  timezonePermission.textContent = tr(statusKey);
  document.getElementById('timezone-capability').textContent = tr(statusKey);
  return allowed;
}

let assignments = null;
let assignmentsCurrent = false;
let editorReturnFocus = null;
setupLanguagePicker(globalForm);
setupLanguagePicker(profileForm);
let snapshot;
let expiryPending = false;
let staleRevision;
let busy = false;
let privacyRefreshPending = false;
let privacyRevocations = 0;
let connectionIntent = 0;
let connectionRequest = 0;
let nrrLanguage = null;
const policyPanel = document.getElementById('nrr-secondary-policy');
const useLanguage = document.getElementById('nrr-use-language');
const exitStatus = document.getElementById('nrr-site-exit-status');
const rememberButton = document.getElementById('nrr-remember-mismatch');
const regionComparison = document.getElementById('nrr-region-comparison');
let currentPolicy = null;
let lastNrrTimezone = null;
let regionSequence = 0;
let editorRevision;
let latestReply = {};
let nextConnectionPoll = 0;
let localTimezones;
const named = setupNamedProfiles({
  state: () => snapshot, busy: () => busy, setBusy, requestSites, finishMutation, timezoneSupported,
});
const siteChoice = document.getElementById('site-named');
siteChoice.addEventListener('change', () => {
  const profile = named.selectedProfile();
  if (profile) {
    profileForm.elements.languageMode.value = profile.languageMode;
    profileForm.elements.language.value = profile.languageMode === 'manual' ? profile.language : '';
    profileForm.elements.includeSubdomains.checked = false;
    updateLanguageField(profileForm);
    zoneInput.value = profile.timezone ?? '';
    zoneMode.value = profile.timezone ? 'manual' : 'inherit';
    siteExtended.checked = Boolean(profile.extendedTimezone);
  }
  named.updateHint();
  updateEditor();
});

function detachChoice(event) {
  if (!siteChoice.value || event?.target === siteChoice) return;
  if (event?.target === profileForm.elements.host) {
    named.updateHint();
    return;
  }
  siteChoice.value = '';
  named.updateHint();
}

function updateClock() {
  const system = zoneMode.value === 'system';
  zoneInput.placeholder = tr(zoneMode.value === 'manual' ? 'site_timezone_example'
    : siteDuration.value ? 'temporary_site_keep_timezone_short' : 'mode_global_inherit');
  zoneInput.hidden = system;
  zoneInput.disabled = system || !timezoneSupported;
  document.getElementById('site-timezone-value-label').hidden = system;
  document.getElementById('site-timezone-input-help').hidden = system;
  const value = system ? '' : zoneInput.value.trim();
  const clock = timezonePreview(value, api.i18n.getUILanguage());
  zoneClock.hidden = !clock;
  zoneClock.textContent = clock;
  resetZone.hidden = (!value && !system) || Boolean(siteDuration.value);
  document.getElementById('site-extended-choice').hidden = !timezoneSupported || !value || Boolean(siteDuration.value);
  document.getElementById('site-extended-help').hidden = !timezoneSupported || !value || Boolean(siteDuration.value);
  if (!value) siteExtended.checked = false;
}

function editorHost() {
  try { return normalizeHost(profileForm.elements.host.value.trim()); } catch { return null; }
}

function updateInheritance(host, summary, current) {
  const language = document.getElementById('language-inheritance');
  const zone = document.getElementById('timezone-inheritance');
  const channel = document.getElementById('editor-channel');
  const activeStatus = document.getElementById('editor-temporary-status');
  language.hidden = zone.hidden = !host;
  channel.hidden = !host || !currentPolicy;
  if (!host) {
    activeStatus.hidden = true;
    return;
  }
  const uncertain = summary.role === 'unknown' && snapshot.regionalEnabled;
  channel.textContent = tr(summary.role === 'unknown' ? 'popup_summary_unknown' : `sites_${summary.role}`);
  const inherited = summary.inherited;
  const inheritedLanguage = inherited.value ? languageName(inherited.value) : tr('mode_system');
  language.textContent = uncertain && !inherited.sourceHost ? tr('editor_assignment_pending')
    : tr('editor_inherit_value', inheritedLanguage) + (inherited.sourceHost ? ' · ' + inherited.sourceHost : '');
  zone.textContent = uncertain && !localTimezones?.siteOnly ? tr('editor_assignment_pending')
    : tr('editor_inherit_value', summary.timezone.value || tr('mode_system'))
      + (summary.timezone.source === 'regional' ? ' · ' + tr('popup_summary_regional') : '');
  const active = activeTemporarySites(snapshot).find(site => site.host === host);
  activeStatus.hidden = !active;
  activeStatus.textContent = active
    ? tr('temporary_site_until', new Date(active.expiresAt).toLocaleString(api.i18n.getUILanguage())) : '';
  if (!siteDuration.value) return;
  language.textContent = tr('temporary_site_saved_value', current.language.value ? languageName(current.language.value) : tr('mode_system'));
  zone.textContent = tr('temporary_site_saved_value', current.timezone.value || tr('mode_system'));
}

let activeConflict = null;
async function renderRegion() {
  const sequence = ++regionSequence;
  activeConflict = null;
  if (profileForm.hidden || !snapshot) return;
  updateClock();
  const host = editorHost();
  const manual = zoneMode.value === 'system' ? '' : zoneInput.value.trim();
  let context = latestReply;
  if (host && snapshot.regionalEnabled && currentPolicy?.siteRules && !currentPolicy.siteRules.defaultRoute) {
    // Read the cached decision only. A preview must not contact the service.
    context = await request({ type: 'getState', hostname: host });
    if (sequence !== regionSequence) return;
  }
  const saved = { ...snapshot, temporarySiteExceptions: [] };
  const state = { ...saved, profiles: saved.profiles.filter(item => item.host !== host) };
  const summary = host && siteSummary(host, { ...context, state, localTimezones });
  const current = host && siteSummary(host, { ...context, state: saved, localTimezones });
  updateInheritance(host, summary, current);
  const applicable = summary?.role === 'secondary' && snapshot.regionalEnabled && manual;
  if (!applicable) {
    regionComparison.hidden = rememberButton.hidden = true;
    return;
  }
  const choice = readProfile(profileForm);
  const selectedLanguage = {
    manual: choice.language, system: null, route: summary.routeLanguage, inherit: summary.inherited.value,
  }[choice.languageMode];
  const input = {
    host, mode: 'manual', profile: context.nrrSecondaryPolicy,
    choice: { timezone: manual, language: selectedLanguage },
  };
  const decision = decideSiteRegion({ ...input, remembered: await savedMismatch(api.storage.local, host) });
  if (sequence !== regionSequence) return;
  const conflict = decision.status === 'conflict';
  if (conflict) activeConflict = input;
  regionComparison.hidden = !conflict && decision.status !== 'acknowledged';
  regionComparison.dataset.tone = conflict ? 'warning' : 'info';
  rememberButton.hidden = !conflict;
  exitStatus.textContent = tr(conflict ? 'nrr_site_exit_conflict' : 'nrr_site_exit_acknowledged', decision.timezone);
}

rememberButton.addEventListener('click', async () => {
  if (!activeConflict || busy) return;
  try {
    await rememberMismatch(api.storage.local, activeConflict);
    await renderRegion();
  } catch (error) {
    reportError(error);
  }
});
function updateEditor() {
  timezoneStatus.textContent = '';
  renderRegion().catch(reportError);
}
function updateDuration() {
  const temporary = Boolean(siteDuration.value);
  const mode = profileForm.elements.languageMode;
  const inherit = mode.querySelector('option[value="inherit"]');
  if (inherit) inherit.textContent = tr(temporary ? 'temporary_site_keep_language' : 'mode_inherit');
  document.getElementById('site-timezone-inherit').textContent =
    tr(temporary ? 'temporary_site_keep_timezone_short' : 'editor_reset_timezone');
  if (temporary && mode.value === 'route') {
    mode.value = 'inherit';
    updateLanguageField(profileForm);
  }
  const route = mode.querySelector('option[value="route"]');
  if (route) route.hidden = temporary;
  profileForm.elements.includeSubdomains.disabled = temporary;
  siteExtended.disabled = temporary;
  document.getElementById('site-duration-help').hidden = !temporary;
  document.getElementById('site-subdomain-choice').hidden = temporary;
  document.getElementById('site-named-group').hidden = temporary || !snapshot?.namedProfiles?.length;
  document.getElementById('site-timezone-input-help').textContent =
    tr(temporary ? 'temporary_site_keep_timezone' : 'site_timezone_input_help');
  updateClock();
}
siteDuration.addEventListener('change', () => {
  updateDuration();
  updateEditor();
});
zoneMode.addEventListener('change', () => {
  detachChoice();
  if (zoneMode.value === 'inherit') zoneInput.value = '';
  updateEditor();
  if (zoneMode.value === 'manual') zoneInput.focus();
});
zoneInput.addEventListener('input', () => { zoneMode.value = zoneInput.value.trim() ? 'manual' : 'inherit'; });
for (const type of ['input', 'change']) {
  profileForm.addEventListener(type, event => {
    detachChoice(event);
    updateEditor();
  });
}

function renderPolicy(reply) {
  if (!policyPanel || !useLanguage) return;
  latestReply = reply;
  // Give Chromium a chance to retire a worker created before the native
  // permission was granted. Manual checks and revocations stay immediate.
  nextConnectionPoll = reply.nrrConnectionFailure === 'api-unavailable' ? Date.now() + 90_000 : 0;
  const policy = reply.nrrSecondaryPolicy;
  document.getElementById('route-capability').textContent = tr(policy?.siteRules ? 'sites_assignments_read_only'
    : policy ? 'sites_assignments_unavailable' : 'route_unavailable');
  const enabled = snapshot?.regionalEnabled === true;
  const canEnable = Boolean(policy?.siteRules);
  const needsConsent = enabled && canEnable && !policy.siteRules.defaultRoute && !snapshot.regionalHostConsent;
  const needsZoneConsent = timezoneSupported && enabled && !snapshot.regionalTimezoneConsent;
  const retryRemoval = reply.regionalStatus === 'cleanup_pending';
  if (coverageRevision !== snapshot?.revision) {
    regionalExtended.checked = snapshot?.regionalExtendedTimezone === true;
    coverageRevision = snapshot?.revision;
  }
  const canChoose = timezoneSupported && canEnable && !needsConsent && !retryRemoval;
  document.getElementById('regional-extended-choice').hidden = !canChoose;
  document.getElementById('regional-extended-help').hidden = !canChoose;
  regionalZones.hidden = !needsZoneConsent || !canEnable || needsConsent;
  regionalToggle.textContent = tr(retryRemoval ? 'regional_profile_retry_cleanup'
    : needsConsent ? 'regional_profile_confirm_sites'
    : enabled ? 'regional_profile_disable' : 'regional_profile_enable');
  const regionalStatus = reply.regionalStatus ?? 'off';
  const timezone = policyTimezone(policy);
  document.getElementById('regional-profile-status').textContent = tr(
    needsConsent ? 'regional_profile_confirm_sites_help'
      : needsZoneConsent && canEnable ? 'regional_profile_timezone_confirmation'
      : policy && !canEnable && !retryRemoval && regionalStatus === 'off' ? 'regional_profile_missing_rules'
      : regionalStatus === 'off' && !canEnable
      ? 'regional_profile_unavailable' : `regional_profile_${regionalStatus}`);
  assignmentsCurrent = Boolean(policy?.siteRules);
  if (assignmentsCurrent) assignments = policy.siteRules;
  if (reply.integration === 'disconnected') {
    assignments = null;
    lastNrrTimezone = null;
  }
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
  if (policy) lastNrrTimezone = timezone;
  document.getElementById('nrr-policy-timezone').textContent =
    timezone ? tr('nrr_policy_timezone_received', timezone) : '';
  copyTimezone.hidden = !lastNrrTimezone || !timezoneSupported;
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
  detachChoice();
  zoneInput.value = lastNrrTimezone;
  zoneMode.value = 'manual';
  updateEditor();
  zoneInput.focus();
  timezoneStatus.textContent = tr('site_timezone_copied', lastNrrTimezone);
});

resetZone.addEventListener('click', () => {
  if (busy) return;
  detachChoice();
  zoneMode.value = 'inherit';
  zoneInput.value = '';
  updateEditor();
  timezoneStatus.textContent = tr('editor_timezone_cleared');
  zoneInput.focus();
});

useLanguage?.addEventListener('click', () => {
  if (!nrrLanguage || busy) return;
  const language = nrrLanguage;
  const copyToEditor = () => {
    if (busy) return;
    if (profileForm.hidden) openEditor(null, addProfile);
    detachChoice();
    profileForm.elements.languageMode.value = 'manual';
    profileForm.elements.language.value = language;
    updateLanguageField(profileForm);
    updateEditor();
    profileForm.elements[profileForm.elements.host.readOnly ? 'languageChoice' : 'host'].focus();
  };
  if (location.hash.split('?')[0] === '#site-profiles') copyToEditor();
  else {
    window.addEventListener('hashchange', () => requestAnimationFrame(copyToEditor), { once: true });
    location.hash = 'site-profiles';
  }
});

function updateRegionalToggle() {
  const canEdit = !document.getElementById('regional-extended-choice').hidden;
  regionalExtended.disabled = busy || !canEdit;
  saveCoverage.hidden = !canEdit || !snapshot?.regionalEnabled || !snapshot.regionalTimezoneConsent
    || regionalExtended.checked === Boolean(snapshot.regionalExtendedTimezone);
  saveCoverage.disabled = busy || saveCoverage.hidden;
  regionalZones.disabled = busy || !snapshot || !currentPolicy?.siteRules;
  regionalToggle.disabled = busy || !snapshot || (!snapshot.regionalEnabled && !currentPolicy?.siteRules
    && latestReply?.regionalStatus !== 'cleanup_pending');
}

function setBusy(value) {
  busy = value;
  webRtcMode.disabled = value;
  document.querySelector('main').setAttribute('aria-busy', String(value));
  for (const button of document.querySelectorAll('form button, #profile-list button, #add-profile, #named-list button, #named-add, #assign-actions button')) button.disabled = value;
  updateRegionalToggle();
  if (!busy && privacyRefreshPending) {
    privacyRefreshPending = false;
    refreshRegistrations().catch(reportError);
  }
}

function renderProfiles() {
  const list = document.getElementById('profile-list');
  list.replaceChildren();
  // An interrupted reset has already removed the saved profile. Keep the
  // cleanup action reachable without creating another stored exception.
  const profiles = new Map(snapshot.profiles.map(profile => [profile.host, profile]));
  for (const host of snapshot.pendingTimezones ?? []) {
    if (!profiles.has(host) && !snapshot.pausedProfiles?.some(site => site.host === host)) {
      profiles.set(host, { host, languageMode: 'inherit', includeSubdomains: false });
    }
  }
  const rows = siteRows([...profiles.values()], assignments, snapshot.namedProfiles,
    snapshot.pausedProfiles, activeTemporarySites(snapshot));
  named.beginRows();
  const filter = profileFilter.value || 'all';
  const unavailable = !assignments && ['primary', 'secondary'].includes(filter);
  const matches = filterSites(rows, filter, profileSearch.value);
  const status = document.getElementById('site-assignments-status');
  document.getElementById('regional-card').hidden = !profileForm.hidden || (!currentPolicy && !snapshot.regionalEnabled
    && latestReply?.regionalStatus !== 'cleanup_pending');
  status.hidden = Boolean(assignments && assignmentsCurrent && !assignments.omitted);
  status.textContent = tr(!assignments ? 'sites_assignments_unavailable'
    : !assignmentsCurrent ? 'sites_assignments_stale' : 'sites_assignments_partial', String(assignments?.omitted ?? 0));
  document.getElementById('empty-profiles').hidden = unavailable || rows.length > 0;
  document.getElementById('no-profile-matches').hidden = unavailable || rows.length === 0 || matches.length > 0;
  for (const row of matches) {
    const { host: hostname, profile, channels, paused, temporary } = row;
    const item = document.createElement('li');
    const assignable = Boolean(snapshot.namedProfiles?.length);
    if (assignable) named.selectHost(item, hostname);
    const description = document.createElement('div');
    const host = document.createElement('strong');
    host.textContent = hostname;
    const sources = document.createElement('span');
    sources.textContent = [
      ...channels.map(channel => tr(`sites_${channel}`)),
      ...(profile ? [tr(paused ? pausePending(snapshot, hostname) ? 'bulk_paused_pending' : 'bulk_paused' : 'site_local_override')] : []),
      ...(row.profileName ? [tr('named_profile_link', row.profileName)] : []),
      ...(temporary ? [tr('temporary_site_until', new Date(temporary.expiresAt).toLocaleString(api.i18n.getUILanguage()))] : []),
    ].join(' · ');
    description.append(host, sources);
    if (profile && profile.languageMode !== 'inherit') {
      const mode = document.createElement('span');
      mode.textContent = profile.languageMode === 'manual' ? tr('list_manual', languageName(profile.language))
        : tr(`mode_${profile.languageMode}`);
      mode.textContent += ' · ' + tr(profile.includeSubdomains ? 'list_subdomains' : 'list_exact');
      description.append(mode);
    }
    if (hasTimezoneOverride(profile)) {
      const zone = document.createElement('span');
      const status = hasTimezoneOverride(temporary) ? 'temporary_site_overrides_saved'
        : !localTimezones?.available ? 'popup_summary_unavailable'
        : profile.timezoneMode === 'system' ? (localTimezones.systemHosts?.includes(hostname) ? '' : 'popup_summary_pending')
          : localTimezones.registeredHosts.includes(hostname) ? 'popup_summary_registered' : 'popup_summary_pending';
      zone.textContent = [tr('timezone'), profile.timezone || tr('mode_system'), tr('list_exact'),
        ...(!paused && status ? [tr(status)] : [])].join(' · ');
      description.append(zone);
    }
    if ((paused || !hasTimezoneOverride(profile)) && snapshot.pendingTimezones?.includes(hostname)) {
      const pending = document.createElement('span');
      pending.textContent = tr('timezone_removal_pending');
      description.append(pending);
    }
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.disabled = busy;
    const suffix = hostname.startsWith('*.');
    edit.textContent = tr(temporary && !profile ? 'temporary_site_edit'
      : paused ? 'bulk_resume' : suffix ? 'sites_choose_host' : profile ? 'edit' : 'add_site_override');
    edit.setAttribute('aria-label', paused ? edit.textContent + ' · ' + hostname : tr('edit_host', hostname));
    edit.addEventListener('click', () => {
      if (paused) return named.openBulk('resume', hostname);
      openEditor(profile, edit, suffix ? hostname.slice(2) : hostname, !suffix, Boolean(temporary && !profile));
    });
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.disabled = busy;
    remove.textContent = tr(paused ? 'bulk_delete' : 'restore_inheritance');
    remove.setAttribute('aria-label', paused ? remove.textContent + ' · ' + hostname : tr('inherit_host', hostname));
    remove.hidden = !profile;
    remove.addEventListener('click', () => paused ? named.openBulk('delete', hostname) : deleteProfile(profile));
    item.append(description, edit, remove);
    if (temporary) {
      const end = document.createElement('button');
      end.type = 'button';
      end.disabled = busy;
      end.textContent = tr('temporary_site_end');
      end.addEventListener('click', async () => {
        if (busy) return;
        const revision = snapshot.revision;
        setBusy(true);
        try {
          await finishMutation({ type: 'endTemporarySiteException', host: hostname }, 'temporary_site_ended', revision);
        } catch (error) {
          reportError(error);
        } finally {
          setBusy(false);
        }
      });
      item.append(end);
    }
    if (!assignable) named.selectHost(item, hostname);
    list.append(item);
  }
}

function openEditor(profile, trigger, hostname = profile?.host ?? '', lockHost = Boolean(hostname), temporaryMode = false) {
  if (busy || !snapshot || !profileForm.hidden) return;
  if (!temporaryMode && snapshot.pausedProfiles?.some(site => site.host === hostname)) {
    setNotice('bulk_paused_edit', 'warning');
    return;
  }
  editorReturnFocus = trigger;
  editorRevision = snapshot.revision;
  addProfile.hidden = true;
  document.getElementById('sites-card').hidden = true;
  document.getElementById('regional-card').hidden = true;
  const temporary = temporaryMode ? activeTemporarySites(snapshot).find(site => site.host === hostname) : undefined;
  const choice = temporaryMode ? temporary : profile;
  siteDuration.value = temporary ? String((temporary.expiresAt - temporary.startedAt) / 60_000)
    : temporaryMode ? '15' : '';
  zoneInput.value = choice?.timezone || '';
  zoneMode.value = choice?.timezoneMode === 'system' ? 'system' : choice?.timezone ? 'manual' : 'inherit';
  siteExtended.checked = profile?.extendedTimezone === true;
  timezoneStatus.textContent = '';
  const host = profileForm.elements.host;
  host.readOnly = lockHost;
  writeProfile(profileForm, { host: hostname, languageMode: 'inherit', language: '', includeSubdomains: false, ...choice });
  named.showSite(profile);
  document.getElementById('site-editor-title').textContent = tr(profile ? 'edit_host' : 'add_site_profile', profile?.host);
  profileForm.hidden = false;
  updateDuration();
  addProfile.setAttribute('aria-expanded', 'true');
  renderRegion().catch(reportError);
  profileForm.scrollIntoView({ block: 'nearest' });
  (lockHost ? profileForm.elements.languageMode : host).focus();
}

function closeEditor() {
  regionSequence++;
  const notice = document.getElementById('notice');
  if (['named_finish_edit', 'editor_finish_existing'].includes(notice.dataset.key)) notice.hidden = true;
  profileForm.hidden = true;
  profileForm.reset();
  addProfile.hidden = false;
  document.getElementById('sites-card').hidden = false;
  document.getElementById('regional-card').hidden = !currentPolicy && !snapshot.regionalEnabled
    && latestReply?.regionalStatus !== 'cleanup_pending';
  if (globalThis.location?.hash?.startsWith('#site-profiles?')) {
    globalThis.history?.replaceState(null, '', '#site-profiles');
  }
  addProfile.setAttribute('aria-expanded', 'false');
  (editorReturnFocus?.isConnected ? editorReturnFocus : addProfile).focus();
  editorReturnFocus = null;
}

addProfile.addEventListener('click', () => openEditor(null, addProfile));
document.getElementById('cancel-profile').addEventListener('click', closeEditor);
profileSearch.addEventListener('input', () => { if (snapshot) renderProfiles(); });
profileFilter.addEventListener('change', () => { if (snapshot) renderProfiles(); });

async function readSettings() {
  const reply = await request({ type: 'getState' });
  if (reply.capabilities.webRtc && api.permissions?.contains) {
    try {
      reply.hasPrivacy = await api.permissions.contains({ permissions: ['privacy'] });
    } catch {
      // Other settings stay usable if the browser cannot report this permission.
      reply.hasPrivacy = undefined;
    }
  }
  return reply;
}

let watchedWebRtc;
function webRtcControlChanged() {
  const notice = document.getElementById('notice');
  if (notice.dataset.key === 'webrtc_saved') notice.hidden = true;
  if (busy) privacyRefreshPending = true;
  else refreshRegistrations().catch(reportError);
}

function updateWebRtcControls(reply) {
  const { webRtc, pendingWebRtc } = reply.state;
  // The optional API can appear after granting privacy with this page still open.
  const events = reply.capabilities.webRtc && reply.hasPrivacy
    ? api.privacy?.network?.webRTCIPHandlingPolicy?.onChange : undefined;
  if (events !== watchedWebRtc) {
    watchedWebRtc?.removeListener?.(webRtcControlChanged);
    events?.addListener(webRtcControlChanged);
    watchedWebRtc = events;
  }
  const restoring = pendingWebRtc && !webRtc?.enabled;
  webRtcForm.hidden = !reply.capabilities.webRtc;
  const canRestore = webRtc?.enabled || webRtc?.owned || restoring;
  allowRemoval.hidden = !restoring || reply.hasPrivacy === true;
  document.getElementById('webrtc-restore').hidden = !allowRemoval.hidden || !canRestore;
  releaseWebRtc.hidden = reply.hasPrivacy !== true;
  releaseWebRtc.textContent = tr(canRestore ? 'webrtc_release' : 'webrtc_revoke_only');
  const notice = document.getElementById('notice');
  if ((notice.dataset.key === 'webrtc_saved' && !webRtc?.owned)
      || (notice.dataset.key === 'webrtc_released' && reply.hasPrivacy !== false)
      || (notice.dataset.key === 'webrtc_removal_pending' && !restoring)) notice.hidden = true;
  renderWebRtc(reply);
}

async function refresh() {
  const sequence = connectionRequest;
  const reply = await readSettings();
  snapshot = reply.state;
  staleRevision = undefined;
  expiryPending = Boolean(reply.temporarySyncPending);
  localTimezones = reply.localTimezones;
  if (sequence === connectionRequest) {
    renderConnection(reply);
    renderPolicy(reply);
  }
  document.getElementById('pending').hidden = !(snapshot.pending || reply.temporarySyncPending);
  globalForm.elements.languageMode.value = snapshot.global.languageMode;
  globalForm.elements.languageMode.querySelector('option[value="route"]').hidden = snapshot.global.languageMode !== 'route';
  globalForm.elements.language.value = snapshot.global.language || '';
  updateLanguageField(globalForm);
  webRtcMode.value = snapshot.webRtc?.enabled ? snapshot.webRtc.mode ?? 'strict' : 'normal';
  webRtcForm.elements.acknowledge.checked = false;
  updateWebRtcControls(reply);
  named.render();
  renderProfiles();
}

async function finishMutation(message, successKey, revision = snapshot.revision) {
  let result;
  try {
    result = await request({ ...message, baseRevision: revision, confirmed: true });
  } catch (error) {
    await refresh().catch(() => {});
    throw error;
  }
  await refresh();
  if (result.pending) {
    setNotice('pending_changes', 'warning');
    return;
  }
  if (message.type === 'setWebRtc' && message.enabled
      && (!snapshot.webRtc?.owned || !snapshot.webRtc.enabled || snapshot.pendingWebRtc
        || (snapshot.webRtc.mode ?? 'strict') !== message.mode)) {
    setNotice('webrtc_drift', 'warning');
    return;
  }
  setNotice(successKey, 'success');
}

async function setRegionalProfile(enabled, confirmTimezone = false) {
  if (!snapshot || busy) return;
  const extended = confirmTimezone && enabled && !regionalExtended.disabled ? regionalExtended.checked : undefined;
  const revision = snapshot.revision;
  setBusy(true);
  try {
    if (enabled && !await requestSites(['*://*/*'])) {
      throw new Error('permission_denied');
    }
    await finishMutation({ type: 'setRegionalProfile', enabled, ...(timezoneSupported && { confirmTimezone }),
      ...(extended !== undefined && { extendedTimezone: extended }) }, enabled ? 'regional_profile_enabled' : 'saved_reload', revision);
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
}

regionalExtended.addEventListener('change', updateRegionalToggle);
saveCoverage.addEventListener('click', () => {
  if (!saveCoverage.hidden && !saveCoverage.disabled) return setRegionalProfile(true, true);
});
regionalZones.addEventListener('click', () => {
  if (!regionalZones.hidden && !regionalZones.disabled) return setRegionalProfile(true, true);
});
regionalToggle.addEventListener('click', () => {
  if (!snapshot || regionalToggle.disabled) return;
  const enabled = latestReply?.regionalStatus !== 'cleanup_pending' && (!snapshot.regionalEnabled
    || Boolean(currentPolicy?.siteRules && !currentPolicy.siteRules.defaultRoute && !snapshot.regionalHostConsent));
  return setRegionalProfile(enabled, enabled && !snapshot.regionalEnabled);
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
    const granted = await api.permissions.request({ permissions: ['nativeMessaging'] });
    if (intent !== connectionIntent) return;
    if (!granted) {
      await refreshConnection().catch(() => {});
      if (intent === connectionIntent) setNotice('error_permission_denied', 'error');
      return;
    }
    const notice = document.getElementById('notice');
    if (notice.dataset.key === 'error_permission_denied') {
      delete notice.dataset.key;
      notice.hidden = true;
    }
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

document.getElementById('restart-extension').addEventListener('click', event => {
  if (event.currentTarget.hidden || !globalThis.confirm(tr('connection_restart_confirm'))) return;
  try { api.runtime.reload(); }
  catch (error) { reportError(error); }
});

document.getElementById('disconnect-nrr').addEventListener('click', async () => {
  connectionIntent += 1;
  lastNrrTimezone = null;
  try {
    const reply = await request({ type: 'disconnectNrr', confirmed: true });
    if (reply.regionalState && snapshot) Object.assign(snapshot, reply.regionalState);
    renderPolicy({});
    await refreshConnection();
  } catch (error) {
    await refresh().catch(() => {});
    reportError(error);
  }
});

let registrationRequest = 0;
function onlySiteListChanged(before, after) {
  if (!profileForm.hidden || after.revision <= before.revision) return false;
  const otherSettings = ({ revision, profiles, pausedProfiles, ...rest }) => JSON.stringify(rest);
  return otherSettings(before) === otherSettings(after);
}

async function refreshRegistrations() {
  if (!snapshot || busy || document.hidden) return;
  const sequence = ++registrationRequest;
  const before = snapshot;
  const reply = await readSettings();
  if (sequence !== registrationRequest || before !== snapshot || busy) return;
  // Only an unrelated expiry can advance an open editor's base revision.
  localTimezones = reply.localTimezones;
  updateWebRtcControls(reply);
  const now = Date.now();
  if (!expiryPending && !reply.temporarySyncPending && onlyTemporaryExpiry(before, reply.state, now)) {
    const sameHost = before.temporarySiteExceptions.some(site =>
      site.expiresAt <= now && site.host === editorHost());
    if (!sameHost && editorRevision === before.revision) editorRevision = reply.state.revision;
    if (coverageRevision === before.revision) coverageRevision = reply.state.revision;
    snapshot = reply.state;
    if (sameHost && !profileForm.hidden) reportError('conflict');
    renderRegion().catch(reportError);
  } else if (onlySiteListChanged(before, reply.state)) {
    // The popup opens a second tab. Refresh the list without resetting other forms.
    snapshot = reply.state;
    staleRevision = undefined;
    if (coverageRevision === before.revision) coverageRevision = snapshot.revision;
    named.render();
  } else if (reply.state.revision !== snapshot.revision) {
    staleRevision = snapshot.revision;
    editorRevision = undefined;
    localTimezones = { ...localTimezones, registeredHosts: [] };
    reportError('conflict');
  } else {
    snapshot.pending = reply.state.pending;
    snapshot.pendingLanguage = reply.state.pendingLanguage;
    snapshot.pendingTimezones = reply.state.pendingTimezones;
  }
  expiryPending = Boolean(reply.temporarySyncPending);
  document.getElementById('pending').hidden = !(snapshot.pending || expiryPending);
  renderProfiles();
}

function permissionsChanged(change) {
  if (busy && change?.permissions?.includes('privacy')) privacyRefreshPending = true;
  void refreshTimezonePermission();
  refreshRegistrations().catch(reportError);
}
api.permissions?.onAdded?.addListener(permissionsChanged);
api.permissions?.onRemoved?.addListener(change => {
  if (change?.permissions?.includes('privacy')) {
    privacyRevocations++;
    const notice = document.getElementById('notice');
    if (notice.dataset.key === 'webrtc_saved') notice.hidden = true;
  }
  if (change?.permissions?.includes('nativeMessaging')) {
    // Invalidate pending replies as well as the copy action, without resetting a draft.
    connectionIntent += 1;
    connectionRequest += 1;
    if (snapshot) {
      const cleared = { integration: 'disconnected', state: snapshot,
        regionalStatus: snapshot.regionalEnabled ? 'waiting' : 'off' };
      renderConnection(cleared);
      renderPolicy(cleared);
      renderProfiles();
    }
  }
  permissionsChanged(change);
});
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    permissionsChanged();
    if (snapshot) refreshConnection().catch(() => {});
  }
});
setInterval(() => {
  if (!document.hidden) {
    void refreshTimezonePermission();
    if (snapshot && staleRevision !== snapshot.revision
        && snapshot.temporarySiteExceptions?.some(site => site.expiresAt <= Date.now())) {
      return refreshRegistrations().then(refreshConnection).catch(reportError);
    }
    if (snapshot && Date.now() >= nextConnectionPoll) return refreshConnection().catch(() => {});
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
    if (['manual', 'route'].includes(global.languageMode)) {
      if (!await requestSites(['*://*/*'])) throw new Error('permission_denied');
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
  if (busy || !snapshot || profileForm.hidden) return;
  setBusy(true);
  try {
    if (editorRevision !== snapshot.revision) throw new Error('conflict');
    const profile = readProfile(profileForm);
    profile.host = normalizeHost(profile.host);
    const systemZone = zoneMode.value === 'system';
    const value = systemZone ? '' : zoneInput.value.trim();
    if (zoneMode.value === 'manual' && !value) throw new Error('invalid_timezone');
    const timezone = value ? normalizeTimezone(value) : null;
    if (siteDuration.value) {
      const durationMinutes = Number(siteDuration.value);
      if (!TEMPORARY_SITE_DURATIONS.includes(durationMinutes)) throw new Error('invalid_request');
      const message = { type: 'setTemporarySiteException', host: profile.host, durationMinutes };
      if (profile.languageMode !== 'inherit') {
        message.languageMode = profile.languageMode;
        if (profile.languageMode === 'manual') message.language = profile.language;
      }
      if (systemZone) message.timezoneMode = 'system';
      if (timezone) {
        if (!timezoneSupported || !timezoneScripts(api)) throw new Error('timezone_packaged_unavailable');
        message.timezone = timezone;
      }
      if (!message.languageMode && !hasTimezoneOverride(message)) throw new Error('empty_profile');
      if ((message.languageMode || message.timezone) && !await requestSites(originsFor({ host: profile.host }))) {
        throw new Error('permission_denied');
      }
      await finishMutation(message, 'temporary_site_saved', editorRevision);
      closeEditor();
      return;
    }
    if (snapshot.pausedProfiles?.some(site => site.host === profile.host)) {
      setNotice('bulk_paused_edit', 'warning');
      return;
    }
    const existing = snapshot.profiles.find(item => item.host === profile.host);
    if (!profileForm.elements.host.readOnly && existing) throw new Error('profile_exists');
    if (siteChoice.value) {
      await named.assignTo(siteChoice.value, [profile.host], editorRevision);
      closeEditor();
      return;
    }
    const inherited = profile.languageMode === 'inherit';
    if (inherited) profile.includeSubdomains = false;
    const reset = inherited && !timezone && !systemZone;
    const pending = snapshot.pendingTimezones?.includes(profile.host);
    if (reset && !existing && !pending) throw new Error('empty_profile');
    if (reset && !globalThis.confirm(tr('editor_reset_confirm', profile.host))) return;

    // Keep an unchanged zone independent of language edits, even after revocation.
    const languageChanged = profile.languageMode !== (existing?.languageMode ?? 'inherit')
      || (!inherited && (existing?.includeSubdomains !== profile.includeSubdomains
        || (profile.languageMode === 'manual' && existing?.language !== profile.language)));
    const retryZone = timezone && !languageChanged && !localTimezones?.registeredHosts.includes(profile.host);
    const extended = Boolean(timezone && timezoneSupported && siteExtended.checked);
    if (timezone !== (existing?.timezone ?? null) || systemZone !== (existing?.timezoneMode === 'system')
        || retryZone || (pending && !timezone)
        || extended !== Boolean(existing?.extendedTimezone)) {
      if (systemZone) profile.timezoneMode = 'system';
      else profile.timezone = timezone;
      if (extended) profile.extendedTimezone = true;
    }
    if (profile.timezone && (!timezoneSupported || !timezoneScripts(api))) {
      throw new Error('timezone_packaged_unavailable');
    }
    const languageGrant = ['manual', 'route'].includes(profile.languageMode)
      && (languageChanged || !['timezone', 'timezoneMode'].some(field => Object.hasOwn(profile, field)));
    if (languageGrant || profile.timezone) {
      // A subdomain grant for language already covers the exact host for the zone.
      const origins = originsFor({ host: profile.host, includeSubdomains: languageGrant && profile.includeSubdomains });
      if (!await requestSites(origins)) throw new Error('permission_denied');
    }
    const message = reset ? { type: hasTimezoneOverride(existing) || pending ? 'deleteSiteOverrides' : 'deleteProfile', host: profile.host }
      : { type: 'saveProfile', profile };
    await finishMutation(message, reset ? 'editor_restored' : 'editor_saved', editorRevision);
    closeEditor();
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
});

async function deleteProfile(profile) {
  if (busy || !snapshot || !profile || !globalThis.confirm(tr('editor_reset_confirm', profile.host))) return;
  setBusy(true);
  try {
    const withZone = hasTimezoneOverride(profile) || snapshot.pendingTimezones?.includes(profile.host);
    await finishMutation({ type: withZone ? 'deleteSiteOverrides' : 'deleteProfile', host: profile.host }, 'editor_restored');
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
}

async function requestPrivacy() {
  privacyWait.hidden = false;
  try {
    if (!await api.permissions.request({ permissions: ['privacy'] })) throw new Error('permission_denied');
  } finally {
    privacyWait.hidden = true;
  }
}

webRtcMode.addEventListener('change', () => {
  webRtcForm.elements.acknowledge.checked = false;
  if (document.getElementById('notice').dataset.key === 'webrtc_saved') {
    document.getElementById('notice').hidden = true;
  }
});

webRtcForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || !snapshot) return;
  const mode = webRtcMode.value;
  if (mode === 'normal') {
    if (snapshot.webRtc?.enabled || snapshot.webRtc?.owned || snapshot.pendingWebRtc) await restoreWebRtc(false);
    else setNotice('webrtc_unchanged', 'info');
    return;
  }
  if (!webRtcForm.elements.acknowledge.checked) {
    setNotice('webrtc_confirm_required', 'warning');
    webRtcForm.elements.acknowledge.focus();
    return;
  }
  setBusy(true);
  try {
    await requestPrivacy();
    await finishMutation({ type: 'setWebRtc', enabled: true, mode }, 'webrtc_saved');
    webRtcForm.elements.acknowledge.checked = false;
  } catch (error) {
    reportError(error);
  } finally {
    setBusy(false);
  }
});

async function removalConfirmed(revision, revocations) {
  // The permission promise can resolve before the background onAdded handler
  // finishes the saved removal. Retry reads only, never the grant or the write.
  for (const delay of [0, 50, 150, 300, 500]) {
    if (delay) await new Promise(resolve => setTimeout(resolve, delay));
    if (privacyRevocations !== revocations) return false;
    const { state } = await request({ type: 'getState' });
    if (state.revision !== revision || snapshot.revision !== revision || state.webRtc.enabled) {
      throw new Error('conflict');
    }
    if (!await api.permissions.contains({ permissions: ['privacy'] }) || privacyRevocations !== revocations) return false;
    if (!state.pendingWebRtc) return !state.webRtc.owned;
  }
  return false;
}

allowRemoval.addEventListener('click', async () => {
  if (busy || !snapshot || allowRemoval.hidden) return;
  const revision = snapshot.revision;
  const revocations = privacyRevocations;
  setBusy(true);
  try {
    await requestPrivacy();
    if (await removalConfirmed(revision, revocations)) {
      setNotice('webrtc_restored', 'success');
    } else {
      setNotice('webrtc_removal_pending', 'warning');
    }
  } catch (error) {
    reportError(error);
  } finally {
    privacyRefreshPending = true;
    setBusy(false);
  }
});

async function restoreWebRtc(revoke) {
  if (busy || !snapshot || (revoke && releaseWebRtc.hidden)) return;
  setBusy(true);
  try {
    if (revoke) await finishMutation({ type: 'releaseWebRtcAndRevoke' }, 'webrtc_released');
    else await finishMutation({ type: 'setWebRtc', enabled: false }, 'webrtc_restored');
    webRtcForm.elements.acknowledge.checked = false;
  } catch (error) {
    if (error?.message === 'apply_failed') setNotice('webrtc_removal_pending', 'warning');
    else reportError(error);
  } finally {
    setBusy(false);
  }
}

document.getElementById('webrtc-restore').addEventListener('click', () => restoreWebRtc(false));
releaseWebRtc.addEventListener('click', () => restoreWebRtc(true));

for (const id of ['theme', 'font']) {
  const select = document.getElementById(id);
  select.value = localStorage.getItem(`nrr-${id}`) || 'system';
  select.addEventListener('change', () => {
    localStorage.setItem(`nrr-${id}`, select.value);
    applyAppearance();
  });
}

updateLanguageField(profileForm);
const addressCheck = setupAddressCheck(host => {
  if (!snapshot || busy) return;
  openEditor(snapshot.profiles.find(item => item.host === host), document.getElementById('address-check-edit'), host, true);
});
void refreshTimezonePermission();
setupProfileTransfer(refresh);
setupNamedTransfer({ state: () => snapshot, busy: () => busy, setBusy, refresh });
function openSiteLocation() {
  if (!snapshot) return;
  const hash = globalThis.location?.hash ?? '';
  if (!hash.startsWith('#site-profiles?')) return;
  const params = new URLSearchParams(hash.slice(hash.indexOf('?') + 1));
  if (params.get('check') === '1') {
    addressCheck.open(params.get('address') ?? '');
    return;
  }
  const raw = params.get('host');
  if (!raw) return;
  if (!profileForm.hidden || busy) {
    setNotice('editor_finish_existing', 'warning');
    return;
  }
  try {
    const host = normalizeHost(raw);
    const temporaryMode = params.get('temporary') === '1';
    openEditor(snapshot.profiles.find(item => item.host === host), addProfile, host, true, temporaryMode);
    if (temporaryMode) siteDuration.focus();
    else if (timezoneSupported && !zoneInput.hidden) zoneInput.focus();
  } catch (error) {
    reportError(error);
  }
}
globalThis.window?.addEventListener('hashchange', openSiteLocation);
refresh().then(openSiteLocation).catch(error => {
  reportError(error);
  setBusy(true);
});
