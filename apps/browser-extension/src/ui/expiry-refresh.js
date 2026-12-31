function sameValue(previous, next) {
  if (Object.is(previous, next)) return true;
  if (!previous || !next || typeof previous !== 'object' || typeof next !== 'object'
      || Array.isArray(previous) !== Array.isArray(next)) return false;
  if (Array.isArray(previous) && previous.length !== next.length) return false;
  const keys = Object.keys(previous);
  return keys.length === Object.keys(next).length
    && keys.every(key => Object.hasOwn(next, key) && sameValue(previous[key], next[key]));
}

export function onlyTemporaryExpiry(previous, next, now = Date.now()) {
  if (!previous || !next || !Number.isFinite(now)) return false;
  const { revision: before, temporarySiteExceptions: old = [], ...previousSettings } = previous;
  const { revision: after, temporarySiteExceptions: current = [], ...nextSettings } = next;
  if (!Number.isSafeInteger(before) || !Number.isSafeInteger(after) || after !== before + 1) return false;
  const pending = state => state.pending || state.pendingLanguage || state.pendingWebRtc
    || state.pendingTimezones?.length || state.temporarySyncPending;
  if (pending(previousSettings) || pending(nextSettings) || !Array.isArray(old) || !Array.isArray(current)
      || old.some(site => !Number.isSafeInteger(site?.expiresAt))) return false;
  const retained = old.filter(site => site.expiresAt > now);
  return retained.length < old.length && sameValue(retained, current)
    && sameValue(previousSettings, nextSettings);
}
