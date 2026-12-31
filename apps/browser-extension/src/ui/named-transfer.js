import { request, tr } from './common.js';
import { languageName } from './language-picker.js';
import { MAX_NAMED } from '../named-profiles.js';
import { MAX_TRANSFER_BYTES } from '../profile-transfer.js';
import { exportNamedProfiles, previewNamedProfiles } from '../named-transfer.js';

function describe(profile) {
  const language = profile.languageMode === 'manual' ? languageName(profile.language)
    : tr(profile.languageMode === 'system' ? 'mode_system' : 'mode_global_inherit');
  return [tr('transfer_language_value', language), tr('transfer_timezone_value', profile.timezone || tr('mode_global_inherit')),
    profile.extendedTimezone && tr('timezone_extended')].filter(Boolean).join(' · ');
}

function element(tag, text, className = '') {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = className;
  return node;
}

export function setupNamedTransfer({ state, busy, setBusy, refresh }) {
  const file = document.getElementById('named-import-file');
  const list = document.getElementById('named-import-rows');
  const summary = document.getElementById('named-import-summary');
  const actions = document.getElementById('named-import-actions');
  const apply = document.getElementById('named-import-apply');
  const cancel = document.getElementById('named-import-cancel');
  const download = document.getElementById('named-export');
  const status = document.getElementById('named-transfer-status');
  let sequence = 0;
  let preview;

  function show(key, tone = 'info') {
    status.textContent = key ? tr(key) : '';
    status.dataset.tone = tone;
    status.hidden = !key;
  }

  function reset() {
    sequence++;
    preview = undefined;
    list.replaceChildren();
    summary.textContent = '';
    actions.hidden = true;
    apply.disabled = true;
    show(null);
  }

  function selectedNames() {
    return preview.choices.filter(item => item.box.checked).map(item => item.name);
  }

  function updateSelection() {
    if (!preview) return;
    const count = selectedNames().length;
    summary.textContent = preview.summary + ' · ' + tr('named_selected', String(count));
    apply.disabled = !count || count > preview.free;
    show(count > preview.free ? 'transfer_named_limit' : null, 'warning');
  }

  function render(rows) {
    const counts = { new: 0, same: 0, conflict: 0 };
    for (const row of rows) {
      counts[row.status]++;
      const item = element('li', '');
      item.append(element('strong', row.name), element('span', tr(`transfer_${row.status}`), 'transfer-kind'));
      if (row.status === 'conflict') item.append(element('p', tr('transfer_before', describe(row.before))));
      item.append(element('p', tr('transfer_after', describe(row.after))));
      if (row.status !== 'same') {
        const label = element('label', '', 'check');
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = row.status === 'new';
        label.append(box, element('span', row.status === 'new' ? tr('transfer_named_add') : tr('transfer_named_copy', row.target)));
        item.append(label);
        preview.choices.push({ name: row.name, box });
      }
      list.append(item);
    }
    preview.summary = ['new', 'conflict', 'same'].map(kind => tr(`transfer_count_${kind}`, String(counts[kind])))
      .concat(tr('transfer_named_free', String(preview.free))).join(' · ');
    actions.hidden = false;
    updateSelection();
  }

  file.addEventListener('change', async () => {
    reset();
    const input = file.files?.[0];
    if (!input) return;
    if (busy() || !state()) { file.value = ''; return; }
    const ticket = sequence;
    try {
      if (input.size > MAX_TRANSFER_BYTES) throw new Error('import_size');
      const text = new TextDecoder('utf-8', { fatal: true }).decode(await input.arrayBuffer());
      if (ticket !== sequence) return;
      const { revision, namedProfiles = [] } = state();
      const rows = previewNamedProfiles(text, namedProfiles);
      preview = { text, baseRevision: revision, choices: [], free: MAX_NAMED - namedProfiles.length };
      render(rows);
    } catch (error) {
      if (ticket !== sequence) return;
      reset();
      file.value = '';
      show(error.message === 'import_size' ? 'error_import_size' : 'transfer_named_invalid', 'error');
    }
  });
  list.addEventListener('change', updateSelection);
  cancel.addEventListener('click', () => {
    if (busy()) return;
    reset();
    file.value = '';
    file.focus();
  });
  apply.addEventListener('click', async () => {
    if (busy() || !preview || apply.disabled) return;
    const { text, baseRevision } = preview;
    const names = selectedNames();
    if (!names.length || names.length > preview.free) return;
    setBusy(true);
    apply.disabled = file.disabled = cancel.disabled = true;
    for (const { box } of preview.choices) box.disabled = true;
    try {
      if (state().revision !== baseRevision) throw new Error('conflict');
      await request({ type: 'importNamedProfiles', text, names, baseRevision, confirmed: true });
      reset();
      file.value = '';
      show('transfer_named_saved', 'success');
      await refresh().catch(() => show('transfer_named_refresh', 'warning'));
    } catch (error) {
      if (error.message === 'conflict') {
        reset();
        file.value = '';
        show('transfer_preview_outdated', 'warning');
        await refresh().catch(() => {});
      } else {
        apply.disabled = false;
        for (const { box } of preview.choices) box.disabled = false;
        show(error.message === 'storage_failed' ? 'error_storage_failed' : 'error_generic', 'error');
      }
    } finally {
      file.disabled = cancel.disabled = false;
      setBusy(false);
    }
  });
  download.addEventListener('click', () => {
    if (busy() || !state()) return;
    const profiles = state().namedProfiles ?? [];
    if (!profiles.length) { show('named_empty'); return; }
    const text = exportNamedProfiles(profiles);
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    try {
      const link = document.createElement('a');
      link.download = 'nrr-regional-profiles.json';
      link.href = url;
      link.click();
    } finally {
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  });
}
