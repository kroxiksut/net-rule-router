import { api, request, tr } from './common.js';
import { languageName } from './language-picker.js';
import { MAX_TRANSFER_BYTES } from '../profile-transfer.js';

export function describe(profile) {
  if (!profile) return tr('transfer_no_local');
  let mode = {
    inherit: () => tr('mode_global_inherit'),
    system: () => tr('mode_system'),
    manual: () => languageName(profile.language),
    route: () => tr('mode_route'),
  }[profile.languageMode]();
  if (profile.languageMode !== 'inherit') mode += ' · ' + tr(profile.includeSubdomains ? 'list_subdomains' : 'list_exact');
  const zone = [profile.timezone || tr(profile.timezoneMode === 'system' ? 'mode_system' : 'mode_global_inherit'),
    profile.extendedTimezone && tr('timezone_extended')]
    .filter(Boolean).join(' · ');
  return [tr('transfer_language_value', mode), tr('transfer_timezone_value', zone)].join(' / ');
}

function element(tag, text, className = '') {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = className;
  return node;
}

function errorKey(error) {
  const known = ['import_size', 'import_version', 'import_invalid', 'import_unavailable',
    'permission_required', 'permission_denied', 'storage_failed', 'too_many_profiles',
    'timezone_file_unavailable', 'timezone_packaged_unavailable'];
  return known.includes(error?.message) ? `error_${error.message}` : 'error_generic';
}

export function setupProfileTransfer(refresh) {
  const file = document.getElementById('profile-import-file');
  const list = document.getElementById('profile-import-rows');
  const summary = document.getElementById('profile-import-summary');
  const actions = document.getElementById('profile-import-actions');
  const apply = document.getElementById('profile-import-apply');
  const cancel = document.getElementById('profile-import-cancel');
  const download = document.getElementById('profile-export');
  const status = document.getElementById('profile-transfer-status');
  let sequence = 0;
  let preview;
  let busy = false;

  function show(key, tone = 'info') {
    status.textContent = key ? tr(key) : '';
    status.dataset.tone = tone;
    status.hidden = !key;
  }

  function clearPreview() {
    sequence++;
    preview = undefined;
    list.replaceChildren();
    summary.textContent = '';
    actions.hidden = true;
  }

  function reset() {
    clearPreview();
    file.value = '';
  }

  function render(rows) {
    const counts = { new: 0, conflict: 0, same: 0 };
    const changes = [];
    for (const row of rows) {
      counts[row.status]++;
      const item = element('li', '');
      item.append(element('strong', row.after.host), element('span', tr(`transfer_${row.status}`), 'transfer-kind'));
      if (row.status !== 'same') {
        if (row.paused) item.append(element('p', tr('bulk_paused_replace'), 'help'));
        item.append(element('p', tr('transfer_before', describe(row.before))),
          element('p', tr('transfer_after', describe(row.after))));
        const notices = row.blocked ? ['transfer_timezone_unavailable'] : [
          row.waitingForNrr && 'transfer_wait_nrr', row.missingOrigin && 'transfer_requires_access',
        ].filter(Boolean);
        for (const key of notices) item.append(element('p', tr(key), 'help'));
        if (!row.blocked) {
          const label = element('label', '', 'check');
          const box = document.createElement('input');
          box.type = 'checkbox';
          box.value = row.after.host;
          box.checked = row.status === 'new';
          label.append(box, element('span', tr(row.status === 'new' ? 'transfer_add' : 'transfer_replace')));
          item.append(label);
          changes.push({ box, row });
        }
      }
      list.append(item);
    }
    summary.textContent = ['new', 'conflict', 'same'].map(kind => tr(`transfer_count_${kind}`, String(counts[kind]))).join(' · ');
    actions.hidden = false;
    apply.disabled = !changes.some(({ box }) => box.checked);
    return changes;
  }

  file.addEventListener('change', async () => {
    if (busy) return;
    clearPreview();
    show(null);
    const item = file.files?.[0];
    if (!item) return;
    if (item.size > MAX_TRANSFER_BYTES) {
      show('error_import_size', 'error');
      file.value = '';
      return;
    }
    const ticket = sequence;
    try {
      const bytes = await item.arrayBuffer();
      let text;
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
      catch { throw new Error('import_invalid'); }
      const result = await request({ type: 'previewSiteImport', text });
      if (ticket !== sequence) return;
      preview = { text, baseRevision: result.baseRevision, changes: render(result.rows) };
    } catch (error) {
      if (ticket !== sequence) return;
      show(errorKey(error), 'error');
      file.value = '';
    }
  });

  list.addEventListener('change', () => {
    apply.disabled = busy || !preview?.changes.some(({ box }) => box.checked);
  });
  cancel.addEventListener('click', () => {
    if (busy) return;
    reset();
    show(null);
    file.focus();
  });
  apply.addEventListener('click', async () => {
    if (!preview || busy) return;
    const { text, baseRevision, changes } = preview;
    const selected = changes.filter(({ box }) => box.checked);
    if (selected.length === 0) return;
    const origins = [...new Set(selected.map(({ row }) => row.missingOrigin).filter(Boolean))];
    busy = file.disabled = apply.disabled = cancel.disabled = true;
    for (const { box } of changes) box.disabled = true;
    try {
      if (origins.length && !await api.permissions.request({ origins })) throw new Error('permission_denied');
      const result = await request({ type: 'applySiteImport', text, baseRevision, confirmed: true,
        hosts: selected.map(({ row }) => row.after.host) });
      reset();
      show(result.pending ? 'transfer_saved_waiting' : 'transfer_saved', result.pending ? 'warning' : 'success');
      await refresh().catch(() => {});
    } catch (error) {
      if (['conflict', 'permission_required', 'import_unavailable'].includes(error?.message)) {
        reset();
        show({
          conflict: 'transfer_preview_outdated', permission_required: 'transfer_permissions_changed',
          import_unavailable: 'error_import_unavailable',
        }[error.message], 'warning');
      } else {
        show(errorKey(error), 'error');
      }
    } finally {
      busy = file.disabled = cancel.disabled = false;
      for (const { box } of changes) box.disabled = false;
      apply.disabled = !preview?.changes.some(({ box }) => box.checked);
    }
  });
  download.addEventListener('click', async () => {
    if (download.disabled) return;
    download.disabled = true;
    try {
      const { text } = await request({ type: 'exportSiteExceptions' });
      const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
      try {
        const link = document.createElement('a');
        link.download = 'nrr-site-exceptions.json';
        link.href = url;
        link.click();
      } finally {
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    } catch {
      show('transfer_export_failed', 'error');
    } finally {
      download.disabled = false;
    }
  });
}
