import { api, tr, localize, request, reportError, setNotice, readProfile, writeProfile, updateLanguageField, originsFor, setBusy, renderConnection, renderIntegration, renderWebRtc } from './common.js';
import { languageName, setupLanguagePicker } from './language-picker.js';

localize();
let connectionRequest = 0;
setInterval(() => {
  if (!document.hidden) {
    const sequence = ++connectionRequest;
    request({ type: 'getIntegration' }).then(reply => {
      if (sequence === connectionRequest) renderIntegration(reply.integration, reply.nrrConnectionFailure);
    }).catch(() => {});
  }
}, 3000);
const form = document.getElementById('site-form');
const sitePanel = document.getElementById('site-panel');
setupLanguagePicker(form);
let snapshot;
let currentHost;
let busy = false;

function updateScope() {
  document.getElementById('scope').textContent = tr(
    form.elements.languageMode.value === 'inherit' ? 'scope_inherited' : form.elements.includeSubdomains.checked ? 'scope_subdomains' : 'scope_exact',
    currentHost || '',
  );
}

async function refresh() {
  const reply = await request({ type: 'getState' });
  snapshot = reply.state;
  renderConnection(reply);
  const routeOption = form.elements.languageMode.querySelector('option[value="route"]');
  if (routeOption) {
    const available = reply.nrrSecondaryPolicy?.language?.state === 'configured'
      && typeof reply.nrrSecondaryPolicy.language.value === 'string'
      && reply.nrrSecondaryPolicy.language.value.length > 0;
    routeOption.disabled = !available;
    routeOption.textContent = tr(available ? 'mode_route' : 'mode_route_unavailable');
  }
  const profiles = snapshot.profiles.filter(profile => profile.languageMode !== 'inherit');
  const exact = profiles.find(profile => profile.host === currentHost);
  const broader = profiles.filter(profile => profile.includeSubdomains && currentHost.endsWith(`.${profile.host}`)).sort((a, b) => b.host.length - a.host.length)[0];
  const inherited = document.getElementById('inherited-profile');
  inherited.hidden = Boolean(exact || !broader);
  if (!exact && broader) {
    const value = broader.languageMode === 'manual' ? tr('list_manual', languageName(broader.language)) : tr(`mode_${broader.languageMode}`);
    inherited.textContent = tr('broader_profile', [broader.host, value]);
  }
  writeProfile(form, exact || { host: currentHost, includeSubdomains: false, languageMode: 'inherit', language: '' });
  renderWebRtc(reply);
  updateScope();
}

document.getElementById('open-options').addEventListener('click', () => {
  api.tabs.create({ url: api.runtime.getURL('ui/options.html#site-profiles') }).catch(reportError);
});
form.elements.languageMode.addEventListener('change', () => {
  updateLanguageField(form);
  updateScope();
});
form.elements.includeSubdomains.addEventListener('change', updateScope);

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || !snapshot) return;
  busy = true;
  setBusy(form, true);
  try {
    const profile = readProfile(form);
    if (profile.languageMode === 'manual') {
      const granted = await api.permissions.request({ origins: originsFor(profile) });
      if (!granted) throw new Error('permission_denied');
    }
    const inherited = profile.languageMode === 'inherit';
    const change = inherited ? { type: 'deleteProfile', host: profile.host } : { type: 'saveProfile', profile };
    await request({ ...change, baseRevision: snapshot.revision, confirmed: true });
    await refresh();
    setNotice(inherited ? 'inherited_reload' : 'saved_reload', 'success');
  } catch (error) {
    await refresh().catch(() => {});
    reportError(error);
  } finally {
    busy = false;
    setBusy(form, false);
  }
});

document.getElementById('inherit').addEventListener('click', async () => {
  if (busy || !snapshot) return;
  if (!globalThis.confirm(tr('inherit_confirm'))) return;
  busy = true;
  setBusy(form, true);
  try {
    await request({ type: 'deleteProfile', host: currentHost, baseRevision: snapshot.revision, confirmed: true });
    await refresh();
    setNotice('inherited_reload', 'success');
  } catch (error) {
    await refresh().catch(() => {});
    reportError(error);
  } finally {
    busy = false;
    setBusy(form, false);
  }
});

async function initialize() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  const url = new URL(tab?.url || 'about:blank');
  if (!['http:', 'https:'].includes(url.protocol)) {
    document.getElementById('current-host').textContent = tr('unsupported_page');
    setNotice('open_website');
    const reply = await request({ type: 'getState' });
    renderConnection(reply);
    renderWebRtc(reply);
    return;
  }
  currentHost = url.hostname.replace(/\.$/u, '');
  document.getElementById('current-host').textContent = currentHost;
  await refresh();
  sitePanel.hidden = false;
}

initialize().catch(error => {
  sitePanel.hidden = true;
  reportError(error);
});
