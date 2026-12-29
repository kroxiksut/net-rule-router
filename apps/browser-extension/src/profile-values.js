import { validBrowserHost } from './regional-profile.js';

export function normalizeHost(value) {
  if (typeof value !== 'string' || value.length > 253 || !value || /[\s/:?#@\\*]/u.test(value)) {
    throw new Error('invalid_host');
  }
  try {
    const host = new URL(`https://${value}`).hostname.replace(/\.$/u, '');
    if (validBrowserHost(host)) return host;
  } catch { /* Invalid URL host. */ }
  throw new Error('invalid_host');
}

export function normalizeLanguage(value) {
  if (typeof value !== 'string' || value.length > 64 || !/^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/u.test(value)) {
    throw new Error('invalid_language');
  }
  try {
    return Intl.getCanonicalLocales(value)[0];
  } catch {
    throw new Error('invalid_language');
  }
}
