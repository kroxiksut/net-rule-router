import { api, tr, localize, request, reportError, setNotice, readProfile, writeProfile, updateLanguageField, originsFor, siteAccess, setBusy, renderConnection, renderWebRtc } from './common.js';
import { languageName, setupLanguagePicker } from './language-picker.js';
import { siteSummary } from './site-summary.js';
import { hostRegex } from '../controller.js';
import { inspectOpenSite, openNrrDiagnostics } from './site-diagnostics.js';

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

const byId = id => document.getElementById(id);
function openOptions(section) {
  return api.tabs.create({ url: api.runtime.getURL(`ui/options.html#${section}`) }).catch(reportError);
}
const editCurrentSite = host => openOptions(`site-profiles?host=${encodeURIComponent(host)}`);

function valueText(value) {
  return value ? languageName(value) : tr('mode_system');
}

function sourceText(field) {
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
    if (!field.value) return;
    const regional = field.source === 'regional';
    const route = field.source === 'route';
    const profile = state.profiles.find(item => item.host === field.sourceHost);
    const broad = regional || !field.sourceHost;
    // Language can inherit from a suffix. Local time-zone registrations are exact.
    const target = field === timezone ? { host: currentHost } : profile ?? { host: currentHost };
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
  if (state.regionalEnabled || savedRoute) missing.native ||= await contains({ permissions: ['nativeMessaging'] }) === false;
  if (state.regionalEnabled) missing.broad ||= await contains({ origins: ['*://*/*'] }) === false;
  if (language.status === 'configured' && (language.value || language.sourceHost)) {
    const confirmed = await headerRuleMatches(language).catch(() => false);
    if (!confirmed) language.status = 'unconfirmed';
    else if (language.value) language.status = 'headers';
  }
  return missing;
}

function showNextSteps(reply, summary, missing) {
  byId('popup-missing-rules').hidden = !(reply.nrrServiceStatus === 'negotiated'
    && reply.nrrSecondaryPolicy && !reply.nrrSecondaryPolicy.siteRules);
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
  const saved = ['saved_reload', 'inherited_reload'].includes(byId('notice').dataset.key) && !byId('notice').hidden;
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

function showField(name, field) {
  const value = document.getElementById(`summary-${name}`);
  value.textContent = name === 'language' ? valueText(field.value) : field.value || tr('mode_system');
  const detail = document.getElementById(`${name}-source`);
  const status = ['registered', 'unavailable', 'pending', 'permission', 'headers', 'unconfirmed'].includes(field.status)
    ? tr(`popup_summary_${field.status}`) : '';
  const coverage = field.status === 'registered' ? tr('popup_summary_partial') : '';
  detail.textContent = [sourceText(field), status, coverage].filter(Boolean).join(' · ');
  detail.dataset.status = field.status;
}

function updateScope() {
  form.querySelector('button[type="submit"]').disabled = busy ||
    (form.elements.languageMode.value === 'inherit' && document.getElementById('inherit').hidden);
  document.getElementById('scope').textContent = form.elements.languageMode.value === 'inherit'
    ? tr('popup_summary_preview', [valueText(inheritedLanguage.value), sourceText(inheritedLanguage) || tr('mode_system')])
    : tr(form.elements.includeSubdomains.checked ? 'scope_subdomains' : 'scope_exact', currentHost);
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
  showNextSteps(reply, summary, missing);
  if (!currentHost) return;
  updateDiagnosticSummary(summary, reply.state);
  document.getElementById('assigned-channel').textContent = tr(summary.role === 'unknown'
    ? 'popup_summary_unknown' : `sites_${summary.role}`);
  showField('language', summary.language);
  showField('timezone', summary.timezone);
  showReload(summary);
  for (const id of ['assignment', 'language-row', 'timezone-row']) document.getElementById(id).hidden = false;
  const routeOption = form.elements.languageMode.querySelector('option[value="route"]');
  routeOption.disabled = !summary.routeLanguage;
  routeOption.textContent = tr(summary.routeLanguage ? 'mode_route' : 'mode_route_unavailable');
  inheritedLanguage = summary.inherited;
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
  form.hidden = !form.hidden;
  editorButton.setAttribute('aria-expanded', String(!form.hidden));
  if (!form.hidden) {
    form.elements.languageMode.focus();
    form.scrollIntoView({ block: 'nearest' });
  }
});
document.getElementById('edit-timezone').addEventListener('click', () => {
  if (currentHost) return editCurrentSite(currentHost);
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
