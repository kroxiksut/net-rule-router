import { api, tr, localize, request, reportError, setNotice, readProfile, writeProfile, updateLanguageField, originsFor, setBusy, renderConnection, renderWebRtc } from './common.js';
import { languageName, setupLanguagePicker } from './language-picker.js';
import { siteSummary } from './site-summary.js';
import { usesPackagedTimezones } from '../site-timezone.js';

localize();
const form = document.getElementById('site-form');
const sitePanel = document.getElementById('site-panel');
const editorButton = document.getElementById('edit-language');
setupLanguagePicker(form);
let snapshot;
let currentHost;
let sequence = 0;
let inheritedLanguage;
let busy = false;

function valueText(value) {
  return value ? languageName(value) : tr('mode_system');
}

function sourceText(field) {
  if (field.source === 'regional') return tr('sites_secondary');
  if (field.source === 'browser') return '';
  const place = field.sourceHost === currentHost ? tr('site_local_override')
    : field.sourceHost || tr('global_profile');
  return field.source === 'route' ? [place, tr('sites_secondary')].join(' · ') : place;
}

function showField(name, field) {
  const value = document.getElementById(`summary-${name}`);
  value.textContent = name === 'language' ? valueText(field.value) : field.value || tr('mode_system');
  const detail = document.getElementById(`${name}-source`);
  const status = ['registered', 'unavailable', 'pending', 'permission'].includes(field.status)
    ? tr(`popup_summary_${field.status}`) : '';
  detail.textContent = [sourceText(field), status].filter(Boolean).join(' · ');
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
  if (summary?.language.value) {
    const required = { origins: originsFor({ host: currentHost }) };
    if (summary.language.source === 'route') required.permissions = ['nativeMessaging'];
    const allowed = await api.permissions.contains(required).catch(() => false);
    if (!allowed) summary.language.status = 'permission';
  }
  if (ticket !== sequence) return;
  renderConnection(reply);
  renderWebRtc(reply);
  if (!currentHost) return;
  document.getElementById('assigned-channel').textContent = tr(summary.role === 'unknown'
    ? 'popup_summary_unknown' : `sites_${summary.role}`);
  showField('language', summary.language);
  showField('timezone', summary.timezone);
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
  if (!currentHost) return;
  const url = api.runtime.getURL(`ui/options.html#site-profiles?host=${encodeURIComponent(currentHost)}`);
  api.tabs.create({ url }).catch(reportError);
});
document.getElementById('open-options').addEventListener('click', () => {
  api.tabs.create({ url: api.runtime.getURL('ui/options.html#site-profiles') }).catch(reportError);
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
      const granted = await api.permissions.request({ origins: originsFor(profile) });
      if (!granted) throw new Error('permission_denied');
    }
    const change = inherit ? { type: 'deleteProfile', host: currentHost } : { type: 'saveProfile', profile };
    await request({ ...change, baseRevision: snapshot.revision, confirmed: true });
    await refresh();
    form.hidden = true;
    editorButton.setAttribute('aria-expanded', 'false');
    editorButton.focus();
    setNotice(inherit ? 'inherited_reload' : 'saved_reload', 'success');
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
  const url = new URL(tab?.url || 'about:blank');
  if (!['http:', 'https:'].includes(url.protocol) || url.hostname.includes(':')) {
    document.getElementById('current-host').textContent = tr('unsupported_page');
    setNotice('open_website');
    await refresh();
    return;
  }
  currentHost = url.hostname.replace(/\.$/u, '');
  document.getElementById('current-host').textContent = currentHost;
  if (!usesPackagedTimezones(api) && !api.runtime.getManifest().permissions.includes('userScripts')) {
    document.getElementById('edit-timezone').textContent = tr('popup_summary_edit_site');
  }
  await refresh();
  sitePanel.hidden = false;
  setInterval(() => {
    if (!document.hidden && !busy) refresh(false).catch(reportError);
  }, 3000);
}

initialize().catch(error => {
  sitePanel.hidden = true;
  reportError(error);
});
