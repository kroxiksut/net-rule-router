import { nativeHostName } from '../native-connection.js';

function readDocument() {
  let language;
  let languages;
  let timezone;
  // These values come from the page's world. Keep the payload small and
  // tolerate individual properties that a page has made unavailable.
  try { language = navigator.language; } catch { /* Unavailable. */ }
  try {
    languages = [];
    for (let index = 0; index < 8 && index < navigator.languages.length; index++) {
      const value = navigator.languages[index];
      if (typeof value === 'string' && value.length <= 64) languages.push(value);
    }
  } catch { /* Unavailable. */ }
  try { timezone = new Intl.DateTimeFormat().resolvedOptions().timeZone; } catch { /* Unavailable. */ }
  return {
    language: typeof language === 'string' && language.length <= 64 ? language : null,
    languages,
    timezone: typeof timezone === 'string' && timezone.length <= 127 ? timezone : null,
  };
}

function allowedText(value, max) {
  return typeof value === 'string' && value.length <= max && /^[A-Za-z0-9_+./-]+$/u.test(value) ? value : null;
}

async function checkActiveTab(api, target) {
  const [active] = await api.tabs.query({ active: true, currentWindow: true });
  if (active?.id !== target.id || active.url !== target.url) throw new Error('site_diag_changed');
}

export async function inspectOpenSite(api, target) {
  if (!Number.isInteger(target?.id) || target.id < 0 || !/^https?:\/\//u.test(target.url ?? '')) {
    throw new Error('site_diag_unavailable');
  }
  await checkActiveTab(api, target);
  let results;
  try {
    results = await api.scripting.executeScript({
      target: { tabId: target.id, frameIds: [0] }, world: 'MAIN', func: readDocument,
    });
  } catch {
    throw new Error('site_diag_unavailable');
  }
  await checkActiveTab(api, target);
  const value = results?.length === 1 && results[0]?.frameId === 0 ? results[0].result : null;
  if (!value || typeof value !== 'object') throw new Error('site_diag_unavailable');
  const language = allowedText(value.language, 64);
  const languages = Array.isArray(value.languages) ? value.languages.slice(0, 8)
    .map(item => allowedText(item, 64)).filter(Boolean) : [];
  const timezone = allowedText(value.timezone, 127);
  if (!language && !languages.length && !timezone) throw new Error('site_diag_unavailable');
  return { language, languages, timezone };
}

export async function openNrrDiagnostics(api) {
  try {
    if (!await api.permissions.contains({ permissions: ['nativeMessaging'] })) return false;
    const platform = await api.runtime.getPlatformInfo();
    const host = nativeHostName(api, platform?.os);
    if (!host) return false;
    const requestId = globalThis.crypto.randomUUID();
    let timer;
    try {
      const result = await Promise.race([
        api.runtime.sendNativeMessage(host, { type: 'open-diagnostics', protocol: 1, requestId }),
        new Promise(resolve => { timer = setTimeout(() => resolve(null), 3000); }),
      ]);
      return result?.type === 'open-diagnostics' && result.protocol === 1
        && result.requestId === requestId && result.opened === true;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return false;
  }
}
