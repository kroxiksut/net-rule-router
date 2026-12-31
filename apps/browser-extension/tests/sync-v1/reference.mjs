// SPDX-License-Identifier: MIT OR Apache-2.0
// In-memory, single-record contract examples only. No IPC or storage.
import { normalizeHost, normalizeLanguage } from '../../src/profile-values.js';
import { normalizeTimezone } from '../../src/site-timezone.js';

const fields = ['language', 'timezone'];
const keys = ['v', 'group', 'epoch', 'scope', 'op', 'base', 'patch'];
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const token = value => typeof value === 'string' && /^[a-zA-Z0-9_-]{1,64}$/u.test(value);
const revision = value => Number.isSafeInteger(value) && value >= 0;

function validScope(scope) {
  if (scope === 'secondary') return true;
  if (typeof scope !== 'string') return false;
  if (scope.startsWith('named:')) return token(scope.slice(6));
  if (!scope.startsWith('site:')) return false;
  try { return normalizeHost(scope.slice(5)) === scope.slice(5); }
  catch { return false; }
}

function validValue(field, value) {
  if (['inherit', 'system', 'route'].includes(value)) return true;
  if (typeof value !== 'string') return false;
  try {
    if (field === 'timezone') normalizeTimezone(value);
    else if (normalizeLanguage(value) !== value) return false;
    return true;
  } catch { return false; }
}

// Context is produced by a hypothetical trusted service, never by the message.
export function evaluate(state, context, request) {
  const reply = (status, at, next = state) => ({
    result: at === undefined ? { status } : { status, revision: at }, next,
  });
  if (context.verified !== true || !token(context.member)) return reply('forbidden');
  if (!object(request) || request.v !== 1) return reply('unsupported');
  const { group, scope, epoch, op, base, patch } = request;
  if (Object.keys(request).length !== keys.length || !keys.every(key => Object.hasOwn(request, key))
      || !token(op) || !token(group) || !validScope(scope) || !revision(epoch) || !revision(base)
      || !object(patch) || !Object.keys(patch).length
      || !Object.entries(patch).every(([key, value]) => fields.includes(key) && validValue(key, value))) {
    return reply('invalid');
  }
  const selected = fields.filter(field => Object.hasOwn(patch, field));
  if (group !== context.group || scope !== context.scope
      || !selected.every(field => context.writable.includes(field))) return reply('forbidden');
  if (epoch !== context.epoch) return reply('resnapshot');
  if (context.approved !== true) return reply('preview', state.revision);
  const identity = JSON.stringify([group, epoch, context.member, op]);
  const content = JSON.stringify([scope, base, selected.map(field => [field, patch[field]])]);
  const prior = state.receipts.find(receipt => receipt.identity === identity);
  if (prior) return prior.content === content ? reply('replay', prior.revision) : reply('opMismatch');
  if (base < state.minimum || base > state.revision) return reply('resnapshot');
  const changes = selected.filter(field => (state.fields[field] ?? 'inherit') !== patch[field]);
  if (!changes.length) return reply('unchanged', state.revision);
  if (changes.some(field => state.changed[field] > base)) return reply('conflict');
  if (state.revision === Number.MAX_SAFE_INTEGER || state.receipts.length >= 256) return reply('resnapshot');
  const next = structuredClone(state);
  next.revision++;
  for (const field of changes) {
    if (patch[field] === 'inherit') delete next.fields[field];
    else next.fields[field] = patch[field];
    next.changed[field] = next.revision;
  }
  next.receipts.push({ identity, content, revision: next.revision });
  return reply('accepted', next.revision, next);
}
