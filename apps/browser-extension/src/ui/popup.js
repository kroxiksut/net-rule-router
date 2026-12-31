import { api, tr, localize, request, reportError, setNotice, readProfile, writeProfile, updateLanguageField, originsFor, siteAccess, setBusy, renderConnection, renderWebRtc } from './common.js';
import { languageName, setupLanguagePicker } from './language-picker.js';
import { siteSummary } from './site-summary.js';
import { hostRegex } from '../controller.js';
import { inspectOpenSite, openNrrDiagnostics } from './site-diagnostics.js';
import { describe } from './profile-transfer.js';
import { pausePending } from './site-list.js';
import { activeTemporarySites } from '../temporary-sites.js';
import { onlyTemporaryExpiry } from './expiry-refresh.js';

localize();
const requestSites = siteAccess();
const form = document.getElementById('site-form');
const sitePanel = document.getElementById('site-panel');
const editorButton = document.getElementById('edit-language');
setupLanguagePicker(form);
let snapshot;
let currentHost;
let currentTab;
let sequence = 0;
let inheritedLanguage;
let busy = false;
let reloadRequired = false;
let diagnosticRead = 0;
let diagnosticSummary;
let displayedTemporary;

const byId = id => document.getElementById(id);
const quick = byId('quick-profile');
const applyQuick = byId('quick-apply');
let quickState;
let quickDirty = false;
let quickChoices;

function previewQuick() {
  const active = quickState.profiles.find(site => site.host === currentHost);
  const paused = quickState.pausedProfiles?.find(site => site.host === currentHost);
  const profile = quickState.namedProfiles?.find(item => item.id === quick.value);
  const restore = quick.value === ':inherit';
  const lines = [];
  if (paused && pausePending(quickState, currentHost)) lines.push(tr('bulk_paused_pending'));
  if (restore) lines.push(tr('quick_restore_help'));
  else {
    if (profile) lines.push(describe(profile));
    if (paused) lines.push(tr('bulk_paused_replace'));
    if (active && !active.namedProfileId && profile) lines.push(tr('quick_replace'));
  }
  if ((restore || profile) && (active ?? paused)?.includeSubdomains) lines.push(tr('named_narrow'));
  byId('quick-summary').textContent = lines.join(' ');
  applyQuick.disabled = busy || !form.hidden || (restore ? !active && !paused : !profile || profile.id === active?.namedProfileId);
}

function renderQuick(state, reset, temporarySyncPending) {
  const profiles = state.namedProfiles ?? [];
  const active = state.profiles.find(site => site.host === currentHost);
  const paused = state.pausedProfiles?.find(site => site.host === currentHost);
  byId('quick-panel').hidden = !profiles.length && !paused;
  const next = { ...state, temporarySyncPending: Boolean(temporarySyncPending) };
  const now = Date.now();
  const currentSiteExpired = quickState?.temporarySiteExceptions?.some(site =>
    site.host === currentHost && site.expiresAt <= now);
  const keepDraft = !reset && quickState && (state.revision === quickState.revision
    || (quickDirty && !currentSiteExpired && onlyTemporaryExpiry(quickState, next, now)));
  if (keepDraft) {
    quickState = next;
    previewQuick();
    return;
  }
  const stale = !reset && quickDirty;
  quickState = next;
  quickDirty = false;
  const choices = [['', tr('quick_choose')], ...profiles.map(item => [item.id, item.name])];
  if (active || paused) choices.push([':inherit', tr('restore_inheritance')]);
  const signature = JSON.stringify(choices);
  if (signature !== quickChoices) {
    quick.replaceChildren(...choices.map(([value, label]) => {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = label;
      return option;
    }));
    quickChoices = signature;
  }
  quick.value = active?.namedProfileId ?? '';
  previewQuick();
  if (stale) setNotice('error_conflict', 'warning');
}

quick.addEventListener('change', () => {
  quickDirty = true;
  previewQuick();
});
applyQuick.addEventListener('click', async () => {
  if (busy || !quickState || !form.hidden || applyQuick.disabled) return;
  const profile = quickState.namedProfiles?.find(item => item.id === quick.value);
  const restore = quick.value === ':inherit';
  if (!profile && !restore) return;
  const baseRevision = quickState.revision;
  busy = true;
  sequence++;
  quick.disabled = applyQuick.disabled = editorButton.disabled = true;
  try {
    if (profile && (profile.languageMode === 'manual' || profile.timezone)
        && !await requestSites(originsFor({ host: currentHost }))) throw new Error('permission_denied');
    const [active] = await api.tabs.query({ active: true, currentWindow: true });
    if (!active || active.id !== currentTab.id || active.url !== currentTab.url) {
      setNotice('popup_reload_page_changed', 'warning');
      return;
    }
    const action = restore ? { type: 'bulkSiteProfiles', action: 'delete' }
      : { type: 'assignNamedProfile', id: profile.id };
    const result = await request({ ...action, hosts: [currentHost], baseRevision, confirmed: true });
    reloadRequired = true;
    invalidateDiagnostics();
    await refresh();
    if (result.pending) setNotice('pending_changes', 'warning');
    else {
      setNotice(restore ? 'editor_restored' : 'editor_saved', 'success');
      byId('reload-hint').hidden = true;
    }
  } catch (error) {
    await refresh(false).catch(() => {});
    reportError(error);
  } finally {
    busy = false;
    quick.disabled = editorButton.disabled = false;
    previewQuick();
  }
});
function openOptions(section) {
  return api.tabs.create({ url: api.runtime.getURL(`ui/options.html#${section}`) }).catch(reportError);
}
const editCurrentSite = host => openOptions(`site-profiles?host=${encodeURIComponent(host)}`);

function valueText(value) {
  return value ? languageName(value) : tr('mode_system');
}

function sourceText(field) {
  if (field.source === 'temporary') return tr('temporary_site_create');
  if (field.source === 'regional') return tr('popup_summary_regional');
  if (field.source === 'browser') return '';
  const place = field.sourceHost === currentHost ? tr('site_local_override')
    : field.sourceHost ? tr('popup_summary_inherited', field.sourceHost) : tr('global_profile');
  return field.source === 'route' ? [place, tr('sites_secondary')].join(' · ') : place;
}

// Check only patterns we generate. Registration doesn't prove what a server received.
async function headerRuleMatches(field) {
  const dnr = api.declarativeNetRequest;
  const [dynamic, session] = await Promise.all([dnr.getDynamicRules(), dnr.getSessionRules()]);
  const filters = new Set(['^https?://', hostRegex(currentHost, false)]);
  const labels = currentHost.split('.');
  for (let i = 0; i < labels.length; i++) filters.add(hostRegex(labels.slice(i).join('.'), true));
  const matches = [...dynamic, ...session].filter(rule =>
    filters.has(rule.condition.regexFilter) && rule.condition.resourceTypes?.includes('main_frame'));
  const [winner, next] = matches.sort((a, b) => b.priority - a.priority);
  if (!winner || winner.priority === next?.priority) return false;
  if (!field.value) return winner.action.type === 'allow';
  return winner.action.type === 'modifyHeaders' && winner.action.requestHeaders?.some(change =>
    change.header.toLowerCase() === 'accept-language' && change.operation === 'set' && change.value === field.value);
}

async function checkRegistrations({ language, timezone }, state) {
  const grants = new Map();
  function contains(scope) {
    const key = JSON.stringify(scope);
    if (!grants.has(key)) grants.set(key, Promise.resolve().then(() => api.permissions.contains(scope)).catch(() => null));
    return grants.get(key);
  }
  const missing = { site: null, broad: false, native: false };
  async function checkAccess(field) {
    if (!field.value && !(field === language && field.source === 'temporary')) return;
    const regional = field.source === 'regional';
    const route = field.source === 'route';
    const profile = state.profiles.find(item => item.host === field.sourceHost);
    const broad = regional || !field.sourceHost;
    // Language can inherit from a suffix. Local time-zone registrations are exact.
    const target = field === timezone || field.source === 'temporary' ? { host: currentHost }
      : profile ?? { host: currentHost };
    const origins = broad ? ['*://*/*'] : originsFor(target);
    const [site, native] = await Promise.all([
      contains({ origins }),
      regional || route ? contains({ permissions: ['nativeMessaging'] }) : true,
    ]);
    if (site === false && broad) missing.broad = true;
    if (site === false && !broad && !missing.site) {
      missing.site = { host: target.host, suffix: Boolean(target.includeSubdomains) };
    }
    if (native === false) missing.native = true;
    if (native === false || site === false) field.status = 'permission';
    else if (native === null || site === null) field.status = 'unconfirmed';
  }
  await checkAccess(language);
  await checkAccess(timezone);
  const savedRoute = state.global.languageMode === 'route' || state.profiles.some(profile => profile.languageMode === 'route'
    && (profile.host === currentHost || (profile.includeSubdomains && currentHost.endsWith(`.${profile.host}`))));
  if (state.regionalEnabled || savedRoute) {
    const native = await contains({ permissions: ['nativeMessaging'] });
    missing.native ||= native === false;
    if (state.regionalEnabled) {
      const broad = await contains({ origins: ['*://*/*'] });
      missing.broad ||= broad === false;
      missing.regionalAccess = native === true && broad === true;
    }
  }
  if (language.status === 'configured' && (language.value || language.sourceHost)) {
    const confirmed = await headerRuleMatches(language).catch(() => false);
    if (!confirmed) language.status = 'unconfirmed';
    else if (language.value) language.status = 'headers';
  }
  return missing;
}

function showNextSteps(reply, summary, missing) {
  const needsCheck = summary?.needsRegionalNameCheck && missing?.regionalAccess;
  const missingRules = reply.nrrServiceStatus === 'negotiated'
    && reply.nrrSecondaryPolicy && !reply.nrrSecondaryPolicy.siteRules;
  byId('popup-missing-rules').hidden = !(needsCheck || missingRules);
  if (needsCheck || missingRules) {
    byId('popup-rules-hint').textContent = tr(needsCheck ? 'regional_site_check_update' : 'regional_profile_missing_rules');
  }
  if (!summary) return;
  byId('popup-site-access').hidden = !missing.site;
  if (missing.site) {
    // Encode the target at navigation time. No grants are requested by opening settings.
    byId('popup-review-site').dataset.host = missing.site.host;
    byId('popup-site-access-text').textContent = tr(missing.site.suffix ? 'popup_site_access_suffix'
      : 'popup_site_access_exact', missing.site.host);
  }
  byId('popup-regional-access').hidden = !missing.broad;
  const regional = reply.state.regionalEnabled === true;
  byId('popup-regional-access-text').textContent = tr(regional ? 'popup_regional_access' : 'popup_global_access');
  byId('popup-review-regional').hidden = regional;
  byId('popup-grant-regional').hidden = !regional;
  byId('popup-native-access').hidden = !missing.native;
  byId('popup-webrtc-access').hidden = !(reply.state.pendingWebRtc && !reply.state.webRtc?.enabled && missing.privacy);
}

function showReload(summary) {
  const available = summary.language.status === 'headers' || summary.timezone.status === 'registered';
  const saved = ['saved_reload', 'inherited_reload', 'editor_saved', 'editor_restored', 'temporary_site_ended']
    .includes(byId('notice').dataset.key)
    && !byId('notice').hidden;
  byId('reload-hint').hidden = saved || !available;
  byId('reload-tab').hidden = !Number.isInteger(currentTab?.id) || !(reloadRequired || available);
}

function updateDiagnosticSummary(summary, state) {
  const previous = diagnosticSummary;
  // The same IANA zone can be registered for Intl alone or for Date and frames too.
  const { source, sourceHost } = summary.timezone;
  const extended = source === 'regional' ? state.regionalExtendedTimezone === true
    : source === 'site' && state.profiles.find(profile => profile.host === sourceHost)?.extendedTimezone === true;
  diagnosticSummary = { ...summary, extended };
  if (!previous || byId('site-diagnostics').hidden) return;
  const changed = ['language', 'timezone'].some(name =>
    previous[name].value !== summary[name].value || previous[name].status !== summary[name].status);
  if (!changed && previous.extended === extended) return;
  // Retire the reading, including any result still in flight. Only the user can request another.
  invalidateDiagnostics('site_diag_profile_changed');
}

function showField(name, field, state) {
  const value = document.getElementById(`summary-${name}`);
  value.textContent = name === 'language' ? valueText(field.value) : field.value || tr('mode_system');
  const detail = document.getElementById(`${name}-source`);
  const status = ['registered', 'unavailable', 'pending', 'permission', 'headers', 'unconfirmed'].includes(field.status)
    ? tr(`popup_summary_${field.status}`) : '';
  const coverage = field.status === 'registered' ? tr('popup_summary_partial') : '';
  const id = state.profiles.find(item => item.host === field.sourceHost)?.namedProfileId;
  const linked = field.source !== 'temporary' && id && state.namedProfiles?.find(item => item.id === id);
  detail.textContent = [linked ? tr('named_profile_link', linked.name) : sourceText(field), status, coverage]
    .filter(Boolean).join(' · ');
  detail.dataset.status = field.status;
}

function updateScope() {
  form.querySelector('button[type="submit"]').disabled = busy ||
    (form.elements.languageMode.value === 'inherit' && document.getElementById('inherit').hidden);
  document.getElementById('scope').textContent = form.elements.languageMode.value === 'inherit'
    ? tr('popup_summary_preview', [valueText(inheritedLanguage.value), sourceText(inheritedLanguage) || tr('mode_system')])
    : tr(form.elements.includeSubdomains.checked ? 'scope_subdomains' : 'scope_exact', currentHost);
  if (snapshot?.profiles.some(site => site.host === currentHost && site.namedProfileId)) {
    document.getElementById('scope').textContent += ' ' + tr('named_detach_hint');
  }
}

async function refresh(reset = true) {
  const ticket = ++sequence;
  const reply = await request(currentHost ? { type: 'getState', hostname: currentHost } : { type: 'getState' });
  const summary = currentHost && siteSummary(currentHost, reply);
  const missing = summary && await checkRegistrations(summary, reply.state);
  if (missing && reply.capabilities.webRtc && reply.state.pendingWebRtc && !reply.state.webRtc?.enabled) {
    missing.privacy = await api.permissions.contains({ permissions: ['privacy'] }).catch(() => null) === false;
  }
  if (ticket !== sequence) return;
  renderConnection(reply);
  renderWebRtc(reply);
  byId('pending').hidden = !(reply.state.pending || reply.temporarySyncPending);
  showNextSteps(reply, summary, missing);
  if (!currentHost) return;
  updateDiagnosticSummary(summary, reply.state);
  document.getElementById('assigned-channel').textContent = tr(summary.role === 'unknown'
    ? 'popup_summary_unknown' : `sites_${summary.role}`);
  showField('language', summary.language, reply.state);
  showField('timezone', summary.timezone, reply.state);
  const temporary = activeTemporarySites(reply.state).find(site => site.host === currentHost);
  if (displayedTemporary && displayedTemporary !== temporary?.expiresAt) reloadRequired = true;
  displayedTemporary = temporary?.expiresAt;
  showReload(summary);
  for (const id of ['assignment', 'language-row', 'timezone-row']) document.getElementById(id).hidden = false;
  const routeOption = form.elements.languageMode.querySelector('option[value="route"]');
  routeOption.disabled = !summary.routeLanguage;
  routeOption.textContent = tr(summary.routeLanguage ? 'mode_route' : 'mode_route_unavailable');
  inheritedLanguage = summary.inherited;
  renderQuick(reply.state, reset, reply.temporarySyncPending);
  const temporaryStatus = byId('temporary-site-state');
  temporaryStatus.hidden = !temporary;
  temporaryStatus.textContent = temporary
    ? tr('temporary_site_until', new Date(temporary.expiresAt).toLocaleString(api.i18n.getUILanguage())) : '';
  byId('temporary-site-end').hidden = !temporary;
  byId('temporary-site-edit').textContent = tr(temporary ? 'temporary_site_edit' : 'temporary_site_create');
  // Keep the editor's original revision when another window changes the profile.
  if (reset || form.hidden) {
    snapshot = reply.state;
    const exact = snapshot.profiles.find(profile => profile.host === currentHost && profile.languageMode !== 'inherit');
    document.getElementById('inherit').hidden = !exact;
    writeProfile(form, exact || { host: currentHost, includeSubdomains: false, languageMode: 'inherit', language: '' });
  }
  updateScope();
}

editorButton.addEventListener('click', () => {
  if (quickState?.pausedProfiles?.some(site => site.host === currentHost)) return editCurrentSite(currentHost);
  form.hidden = !form.hidden;
  quick.disabled = !form.hidden;
  previewQuick();
  editorButton.setAttribute('aria-expanded', String(!form.hidden));
  if (!form.hidden) {
    form.elements.languageMode.focus();
    form.scrollIntoView({ block: 'nearest' });
  }
});
document.getElementById('edit-timezone').addEventListener('click', () => {
  if (currentHost) return editCurrentSite(currentHost);
});
byId('temporary-site-edit').addEventListener('click', () => {
  if (currentHost && !busy) openOptions(`site-profiles?host=${encodeURIComponent(currentHost)}&temporary=1`);
});
byId('temporary-site-end').addEventListener('click', async () => {
  if (!currentHost || busy || !quickState || byId('temporary-site-end').hidden) return;
  const host = currentHost;
  const baseRevision = quickState.revision;
  const button = byId('temporary-site-end');
  busy = button.disabled = true;
  try {
    const [active] = await api.tabs.query({ active: true, currentWindow: true });
    if (!active || active.id !== currentTab.id || active.url !== currentTab.url) {
      setNotice('popup_reload_page_changed', 'warning');
      return;
    }
    const result = await request({ type: 'endTemporarySiteException', host, baseRevision, confirmed: true });
    reloadRequired = true;
    invalidateDiagnostics();
    await refresh(false);
    setNotice(result.pending ? 'pending_changes' : 'temporary_site_ended', result.pending ? 'warning' : 'success');
    if (!result.pending) byId('reload-hint').hidden = true;
  } catch (error) {
    await refresh(false).catch(() => {});
    reportError(error);
  } finally {
    busy = button.disabled = false;
    previewQuick();
    updateScope();
  }
});
byId('open-options').addEventListener('click', () => openOptions('site-profiles'));
byId('popup-check-address').addEventListener('click', () =>
  openOptions(`site-profiles?check=1&address=${encodeURIComponent(currentHost ?? '')}`));
byId('popup-review-site').addEventListener('click', () => {
  const host = byId('popup-review-site').dataset.host;
  if (host) return editCurrentSite(host);
});
byId('popup-review-regional').addEventListener('click', () => openOptions('browser-defaults'));
byId('popup-grant-regional').addEventListener('click', async () => {
  const button = byId('popup-grant-regional');
  if (button.hidden || button.disabled) return;
  button.disabled = true;
  try {
    if (!await api.permissions.request({ origins: ['*://*/*'] })) throw new Error('permission_denied');
    await refresh(false);
  } catch (error) {
    reportError(error);
  } finally {
    button.disabled = false;
  }
});
byId('popup-rules-connection').addEventListener('click', () => openOptions('connection-settings'));
byId('popup-native-connection').addEventListener('click', () => openOptions('connection-settings'));
byId('popup-open-webrtc').addEventListener('click', () => openOptions('browser-controls'));
byId('reload-tab').addEventListener('click', async () => {
  try {
    const [active] = await api.tabs.query({ active: true, currentWindow: true });
    if (!active || active.id !== currentTab.id || active.url !== currentTab.url) {
      setNotice('popup_reload_page_changed', 'warning');
      return;
    }
    await api.tabs.reload(active.id);
    reloadRequired = false;
    invalidateDiagnostics();
    globalThis.close?.();
  } catch (error) {
    reportError(error);
  }
});

function invalidateDiagnostics(reason) {
  diagnosticRead++;
  byId('site-diagnostics').hidden = !reason;
  if (reason) {
    byId('site-diagnostics-values').hidden = byId('site-diagnostics-note').hidden = true;
    byId('site-diagnostics-status').textContent = tr(reason);
  }
  byId('diagnose-site').disabled = false;
}

byId('diagnose-site').addEventListener('click', async () => {
  const button = byId('diagnose-site');
  if (button.hidden || button.disabled) return;
  const ticket = ++diagnosticRead;
  const values = byId('site-diagnostics-values');
  const note = byId('site-diagnostics-note');
  const status = byId('site-diagnostics-status');
  button.disabled = true;
  byId('site-diagnostics').hidden = false;
  values.hidden = note.hidden = true;
  status.textContent = tr('site_diag_reading');
  try {
    const observed = await inspectOpenSite(api, currentTab);
    if (ticket !== diagnosticRead) return;
    const languages = [...new Set([observed.language, ...observed.languages].filter(Boolean))];
    byId('site-diagnostics-language').textContent = languages.join(', ') || tr('site_diag_unknown');
    byId('site-diagnostics-timezone').textContent = observed.timezone || tr('site_diag_unknown');
    byId('site-diagnostics-date').textContent = tr(observed.dateFormatting === 'matches'
      ? 'site_diag_date_matches' : observed.dateFormatting === 'differs' ? 'site_diag_date_differs' : 'site_diag_unknown');
    const header = diagnosticSummary?.language.status === 'headers';
    const configured = diagnosticSummary?.language.value;
    byId('site-diagnostics-header').textContent = tr(header ? 'site_diag_header_registered'
      : 'site_diag_header_unconfirmed', header ? configured : undefined);
    const expectedZone = diagnosticSummary?.timezone.value;
    let matchedZone = false;
    try {
      matchedZone = Boolean(expectedZone && observed.timezone
        && new Intl.DateTimeFormat('en', { timeZone: expectedZone }).resolvedOptions().timeZone
          === new Intl.DateTimeFormat('en', { timeZone: observed.timezone }).resolvedOptions().timeZone);
    } catch { /* The document returned an unrecognized zone. */ }
    status.textContent = expectedZone && observed.timezone
      ? tr(matchedZone ? 'site_diag_zone_matches' : 'site_diag_zone_differs', expectedZone) : '';
    values.hidden = note.hidden = false;
  } catch (error) {
    if (ticket === diagnosticRead) status.textContent = tr(error?.message === 'site_diag_changed'
      ? 'site_diag_changed' : 'site_diag_unavailable');
  } finally {
    if (ticket === diagnosticRead) button.disabled = false;
  }
});

byId('open-nrr-diagnostics').addEventListener('click', async () => {
  const button = byId('open-nrr-diagnostics');
  const status = byId('nrr-diagnostics-status');
  if (button.disabled) return;
  button.disabled = true;
  status.hidden = true;
  try {
    const opened = await openNrrDiagnostics(api);
    status.textContent = tr(opened ? 'site_diag_nrr_started' : 'site_diag_nrr_manual');
    status.dataset.tone = opened ? 'info' : 'warning';
    status.hidden = false;
  } finally {
    button.disabled = false;
  }
});
form.elements.languageMode.addEventListener('change', () => {
  updateLanguageField(form);
  updateScope();
});
form.elements.includeSubdomains.addEventListener('change', updateScope);

async function saveLanguage(inherit) {
  if (busy || !snapshot) return;
  if (inherit && (document.getElementById('inherit').hidden || !globalThis.confirm(tr('inherit_confirm')))) return;
  busy = true;
  sequence++;
  setBusy(form, true);
  try {
    const profile = inherit ? null : readProfile(form);
    if (profile && ['manual', 'route'].includes(profile.languageMode)) {
      const granted = await requestSites(originsFor(profile));
      if (!granted) throw new Error('permission_denied');
    }
    const change = inherit ? { type: 'deleteProfile', host: currentHost } : { type: 'saveProfile', profile };
    await request({ ...change, baseRevision: snapshot.revision, confirmed: true });
    reloadRequired = true;
    invalidateDiagnostics();
    await refresh();
    form.hidden = true;
    quick.disabled = false;
    editorButton.setAttribute('aria-expanded', 'false');
    editorButton.focus();
    setNotice(inherit ? 'inherited_reload' : 'saved_reload', 'success');
    document.getElementById('reload-hint').hidden = true;
  } catch (error) {
    await refresh().catch(() => {});
    reportError(error);
  } finally {
    busy = false;
    setBusy(form, false);
    previewQuick();
    updateScope();
  }
}

form.addEventListener('submit', event => {
  event.preventDefault();
  void saveLanguage(form.elements.languageMode.value === 'inherit');
});
document.getElementById('inherit').addEventListener('click', () => saveLanguage(true));

async function initialize() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  currentTab = tab;
  const url = new URL(tab?.url || 'about:blank');
  if (!['http:', 'https:'].includes(url.protocol) || url.hostname.includes(':')) {
    document.getElementById('current-host').textContent = tr('unsupported_page');
    setNotice('open_website');
    await refresh();
    return;
  }
  currentHost = url.hostname.replace(/\.$/u, '');
  document.getElementById('current-host').textContent = currentHost;
  await refresh();
  sitePanel.hidden = false;
  byId('diagnose-site').hidden = !Number.isInteger(tab.id);
  setInterval(() => {
    if (!document.hidden && !busy) refresh(false).catch(reportError);
  }, 3000);
}

initialize().catch(error => {
  sitePanel.hidden = true;
  reportError(error);
});
