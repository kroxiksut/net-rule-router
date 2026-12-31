import { api, originsFor, reportError, setNotice, tr, updateLanguageField } from './common.js';
import { setupLanguagePicker } from './language-picker.js';
import { describe } from './profile-transfer.js';
import { pausePending } from './site-list.js';
import { setupTimezonePicker, timezonePreview } from './timezone-picker.js';
import { normalizeHost, normalizeLanguage } from '../profile-values.js';
import { MAX_SITE_PROFILES } from '../profile-transfer.js';
import { normalizeTimezone, timezoneScripts } from '../site-timezone.js';

const byId = id => document.getElementById(id);
function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function fillChoices(select, profiles, manual = false) {
  select.replaceChildren();
  for (const profile of manual ? [{ id: '', name: tr('named_manual') }, ...profiles] : profiles) {
    const option = element('option', profile.name);
    option.value = profile.id;
    select.append(option);
  }
}

function sameValues(a, b) {
  return a.languageMode === b.languageMode && (a.languageMode !== 'manual' || a.language === b.language)
    && (a.timezone || null) === (b.timezone || null) && Boolean(a.extendedTimezone) === Boolean(b.extendedTimezone);
}

function requestedHosts(text, profiles) {
  const hosts = [...new Set(text.split(/[\s,;]+/u).filter(Boolean).map(normalizeHost))];
  if (new Set([...profiles.map(item => item.host), ...hosts]).size > MAX_SITE_PROFILES) {
    throw new Error('too_many_profiles');
  }
  return hosts;
}

export function setupNamedProfiles({ state, busy, setBusy, requestSites, finishMutation, timezoneSupported }) {
  const editor = byId('named-form');
  const name = byId('named-name');
  const zone = byId('named-zone');
  const extended = byId('named-extended');
  const add = byId('named-add');
  const assign = byId('assign-sites');
  const batch = byId('assign-form');
  const bulk = byId('bulk-form');
  let previewed;
  const choice = byId('assign-choice');
  const hostsInput = byId('assign-hosts');
  const siteChoice = byId('site-named');
  const templates = () => state()?.namedProfiles ?? [];
  const find = id => templates().find(profile => profile.id === id);
  const linked = id => state().profiles.filter(site => site.namedProfileId === id);
  const paused = () => state()?.pausedProfiles ?? [];
  const allSites = () => [...state().profiles, ...paused()];
  let editing;
  let editRevision;
  let batchRevision;
  const selected = new Set();
  const boxes = new Map();
  let accessSequence = 0;
  const granted = new Set();

  // Query ahead of the gesture, since a permissions.request after an await can
  // lose its user activation. The controller checks again before any write.
  function checkOrigins(origins) {
    const sequence = ++accessSequence;
    granted.clear();
    if (!api.permissions?.contains) return;
    for (const origin of origins) {
      api.permissions.contains({ origins: [origin] }).then(ok => {
        if (sequence === accessSequence && ok) granted.add(origin);
      }).catch(() => {});
    }
  }
  const checkAccess = hosts => checkOrigins(hosts.flatMap(host => originsFor({ host })));
  api.permissions?.onRemoved?.addListener(change => {
    if (change.origins?.length) {
      accessSequence++;
      granted.clear();
    }
  });

  async function allow(profile, hosts) {
    if (profile.timezone && (!timezoneSupported || !timezoneScripts(api))) throw new Error('timezone_packaged_unavailable');
    if (!profile.timezone && profile.languageMode !== 'manual') return;
    const origins = hosts.flatMap(host => originsFor({ host })).filter(origin => !granted.has(origin));
    if (origins.length && !await requestSites(origins)) throw new Error('permission_denied');
  }

  async function mutate(revision, work) {
    if (busy() || !state()) return;
    setBusy(true);
    try {
      if (revision !== state().revision) throw new Error('conflict');
      await work();
    } catch (error) {
      reportError(error);
    } finally {
      setBusy(false);
    }
  }

  function syncZone() {
    const value = zone.value.trim();
    byId('named-clock').textContent = timezonePreview(value, api.i18n.getUILanguage());
    byId('named-extended-choice').hidden = byId('named-extended-help').hidden = !value || !timezoneSupported;
    if (!value) extended.checked = false;
  }

  function showEditor(profile) {
    if (busy() || !state()) return;
    editing = profile;
    editRevision = state().revision;
    name.value = profile?.name ?? '';
    const { languageMode, language } = editor.elements;
    languageMode.value = profile?.languageMode ?? 'inherit';
    language.value = profile?.languageMode === 'manual' ? profile.language : '';
    updateLanguageField(editor);
    zone.value = profile?.timezone ?? '';
    extended.checked = Boolean(profile?.extendedTimezone);
    syncZone();
    const sites = profile ? linked(profile.id).map(item => item.host) : [];
    const off = profile ? paused().filter(item => item.namedProfileId === profile.id).map(item => item.host) : [];
    checkAccess(sites);
    byId('named-heading').textContent = tr(profile ? 'named_edit' : 'named_add');
    byId('named-save').textContent = tr(sites.length ? 'save_apply' : 'named_save');
    byId('named-impact').textContent = [
      sites.length ? tr('named_impact', String(sites.length)) + ' ' + sites.join(', ') : '',
      off.length ? tr('bulk_paused_link') + ' ' + off.join(', ') : '',
    ].filter(Boolean).join(' · ') || tr('named_unassigned');
    byId('named-card').hidden = add.hidden = true;
    add.setAttribute('aria-expanded', 'true');
    editor.hidden = false;
    name.focus();
  }

  function closeEditor() {
    editor.hidden = true;
    byId('named-card').hidden = add.hidden = false;
    add.setAttribute('aria-expanded', 'false');
    add.focus();
  }

  add.addEventListener('click', () => showEditor());
  byId('named-cancel').addEventListener('click', closeEditor);
  zone.disabled = !timezoneSupported;
  zone.placeholder = tr('mode_global_inherit');
  setupTimezonePicker(zone, byId('named-zones'));
  zone.addEventListener('input', syncZone);
  if (editor.elements) {
    setupLanguagePicker(editor);
    editor.elements.languageMode.addEventListener('change', () => updateLanguageField(editor));
  }
  editor.addEventListener('submit', event => {
    event.preventDefault();
    if (editor.hidden) return;
    return mutate(editRevision, async () => {
      const { languageMode, language } = editor.elements;
      const profile = {
        ...(editing && { id: editing.id }), name: name.value.trim(), languageMode: languageMode.value,
        language: languageMode.value === 'manual' ? normalizeLanguage(language.value.trim()) : 'en',
        timezone: zone.value.trim() ? normalizeTimezone(zone.value.trim()) : null,
        extendedTimezone: Boolean(zone.value.trim() && extended.checked),
      };
      if (!profile.name || (!profile.timezone && profile.languageMode === 'inherit')) throw new Error('invalid_named_profile');
      const sites = editing ? linked(editing.id) : [];
      const propagate = sites.length && !sameValues(profile, editing);
      if (propagate) await allow(profile, sites.map(site => site.host));
      await finishMutation({ type: 'saveNamedProfile', profile }, propagate ? 'saved_reload' : 'named_saved', editRevision);
      closeEditor();
    });
  });

  function render() {
    const list = byId('named-list');
    list.replaceChildren();
    byId('named-empty').hidden = templates().length > 0;
    refreshSelection();
    for (const profile of templates()) {
      const item = document.createElement('li');
      const description = document.createElement('div');
      const count = String(allSites().filter(item => item.namedProfileId === profile.id).length);
      description.append(element('strong', profile.name), element('span', describe(profile)),
        element('span', tr('named_count', count)));
      item.append(description);
      const actions = [
        ['named_assign', () => {
          const start = () => {
            if (!byId('profile-form').hidden) {
              setNotice('named_finish_edit', 'warning');
              return;
            }
            openBatch(profile.id);
          };
          if (location.hash === '#site-profiles') start();
          else {
            window.addEventListener('hashchange', () => requestAnimationFrame(start), { once: true });
            location.hash = 'site-profiles';
          }
        }],
        ['edit', () => showEditor(profile)],
        ['named_delete', () => {
          if (!globalThis.confirm(tr('named_delete_confirm', [profile.name, count]))) return;
          return mutate(state().revision, () => finishMutation({ type: 'deleteNamedProfile', id: profile.id }, 'named_deleted'));
        }],
      ];
      for (const [label, action] of actions) {
        const button = element('button', tr(label));
        button.type = 'button';
        button.setAttribute('aria-label', tr(label) + ' · ' + profile.name);
        button.addEventListener('click', action);
        item.append(button);
      }
      list.append(item);
    }
  }

  function refreshSelection() {
    const active = state().profiles.some(item => selected.has(item.host));
    const inactive = paused().some(item => selected.has(item.host));
    byId('assign-actions').hidden = !batch.hidden || Boolean(previewed) || (!templates().length && !selected.size);
    assign.hidden = !templates().length;
    byId('bulk-pause').hidden = !active;
    byId('bulk-resume').hidden = !inactive;
    byId('bulk-delete').hidden = !active && !inactive;
    byId('selected-count').textContent = selected.size ? tr('named_selected', String(selected.size)) : '';
    byId('clear-selected').hidden = !selected.size;
  }
  function clearSelection() {
    selected.clear();
    for (const box of boxes.values()) box.checked = false;
    refreshSelection();
  }
  byId('clear-selected').addEventListener('click', clearSelection);

  function selectHost(item, host) {
    if (host.startsWith('*.') || (!templates().length && !allSites().some(site => site.host === host))) return;
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = selected.has(host);
    box.disabled = !batch.hidden || Boolean(previewed);
    box.setAttribute('aria-label', tr('named_select', host));
    box.addEventListener('change', () => {
      if (box.checked) selected.add(host);
      else selected.delete(host);
      refreshSelection();
    });
    boxes.set(host, box);
    item.append(box);
  }

  function openBulk(action, onlyHost) {
    if (busy() || !state() || !batch.hidden || previewed) return;
    const targets = onlyHost ? new Set([onlyHost]) : selected;
    const active = action === 'resume' ? [] : state().profiles.filter(item => targets.has(item.host));
    const inactive = action === 'pause' ? [] : paused().filter(item => targets.has(item.host));
    const sites = [...active, ...inactive];
    if (!sites.length) return;
    const origins = action !== 'resume' ? [] : sites.flatMap(site => {
      if (['manual', 'route'].includes(site.languageMode)) return originsFor(site);
      return site.timezone ? originsFor({ host: site.host }) : [];
    });
    checkOrigins(origins);
    const hosts = sites.map(site => site.host);
    previewed = { revision: state().revision, action, hosts, origins };
    const label = tr(`bulk_${action}`);
    const heading = byId('bulk-heading');
    heading.textContent = label + ' · ' + hosts.length;
    byId('bulk-apply').textContent = label;
    byId('bulk-impact').textContent = tr(`bulk_${action}_help`);
    const skipped = [...targets].filter(host => !hosts.includes(host));
    byId('bulk-skip').hidden = !skipped.length;
    byId('bulk-skip').textContent = skipped.length ? tr('bulk_skipped', skipped.join(', ')) : '';
    const list = byId('bulk-preview');
    list.replaceChildren();
    for (const site of sites) {
      const row = element('li', site.host);
      row.append(element('span', [find(site.namedProfileId)?.name, describe(site),
        inactive.includes(site) && tr(pausePending(state(), site.host) ? 'bulk_paused_pending' : 'bulk_paused')].filter(Boolean).join(' · ')));
      list.append(row);
    }
    for (const box of boxes.values()) box.disabled = true;
    bulk.hidden = false;
    refreshSelection();
    bulk.scrollIntoView({ block: 'nearest' });
    heading.focus();
  }
  function closeBulk() {
    previewed = undefined;
    bulk.hidden = true;
    for (const box of boxes.values()) box.disabled = false;
    refreshSelection();
    byId('profile-search').focus();
  }
  for (const action of ['pause', 'resume', 'delete']) {
    byId('bulk-' + action).addEventListener('click', () => openBulk(action));
  }
  byId('bulk-cancel').addEventListener('click', closeBulk);
  bulk.addEventListener('submit', event => {
    event.preventDefault();
    if (!previewed || bulk.hidden) return;
    const { revision, action, hosts, origins } = previewed;
    return mutate(revision, async () => {
      const missing = origins.filter(origin => !granted.has(origin));
      if (missing.length && !await requestSites(missing)) throw new Error('permission_denied');
      await finishMutation({ type: 'bulkSiteProfiles', action, hosts }, 'saved_reload', revision);
      clearSelection();
      closeBulk();
    });
  });

  function preview() {
    const list = byId('assign-preview');
    const impact = byId('assign-impact');
    list.replaceChildren();
    const apply = byId('assign-apply');
    apply.disabled = true;
    const profile = find(choice.value);
    byId('assign-values').textContent = profile ? describe(profile) : '';
    try {
      const hosts = requestedHosts(hostsInput.value, allSites());
      checkAccess(hosts);
      let conflicts = 0;
      for (const host of hosts) {
        const inactive = paused().find(item => item.host === host);
        const previous = inactive ?? state().profiles.find(item => item.host === host);
        const row = element('li', host);
        if (previous) {
          conflicts++;
          const label = find(previous.namedProfileId)?.name;
          row.append(element('p', tr('transfer_before', [label, describe(previous)].filter(Boolean).join(' · '))));
          if (inactive) row.append(element('p', tr('bulk_paused_replace')));
          if (previous.includeSubdomains) {
            const warning = element('p', tr('named_narrow'));
            warning.className = 'notice';
            warning.dataset.tone = 'warning';
            row.append(warning);
          }
        }
        list.append(row);
      }
      impact.textContent = tr('named_counts', [String(hosts.length), String(conflicts)]);
      apply.disabled = !hosts.length || !profile || busy();
      return hosts;
    } catch (error) {
      impact.textContent = error.message === 'too_many_profiles' ? tr('error_too_many_profiles') : tr('error_invalid_host');
    }
  }
  function openBatch(id) {
    if (busy() || !templates().length) return;
    if (previewed) closeBulk();
    if (batch.hidden) {
      batchRevision = state().revision;
      fillChoices(choice, templates());
      hostsInput.value = [...selected].join('\n');
      batch.hidden = false;
      byId('assign-actions').hidden = true;
      assign.setAttribute('aria-expanded', 'true');
      for (const box of boxes.values()) box.disabled = true;
    }
    choice.value = id ?? templates()[0].id;
    preview();
    batch.scrollIntoView({ block: 'nearest' });
    hostsInput.focus();
  }

  function closeBatch() {
    batch.hidden = true;
    refreshSelection();
    assign.setAttribute('aria-expanded', 'false');
    for (const box of boxes.values()) box.disabled = false;
    assign.focus();
  }
  assign.addEventListener('click', () => openBatch());
  byId('assign-cancel').addEventListener('click', closeBatch);
  hostsInput.addEventListener('input', preview);
  choice.addEventListener('change', preview);
  batch.addEventListener('submit', event => {
    event.preventDefault();
    if (batch.hidden) return;
    return mutate(batchRevision, async () => {
      const hosts = requestedHosts(hostsInput.value, allSites());
      if (!hosts.length) throw new Error('invalid_host');
      await assignTo(choice.value, hosts, batchRevision);
      clearSelection();
      closeBatch();
    });
  });
  async function assignTo(id, hosts, revision) {
    const profile = find(id);
    if (!profile) throw new Error('named_profile_missing');
    await allow(profile, hosts);
    await finishMutation({ type: 'assignNamedProfile', id, hosts }, 'saved_reload', revision);
  }

  function showSite(profile) {
    fillChoices(siteChoice, templates(), true);
    siteChoice.value = profile?.namedProfileId ?? '';
    byId('site-named-group').hidden = !templates().length;
    byId('named-narrow').textContent = tr('named_narrow');
    updateHint();
  }
  function updateHint() {
    let host;
    try { host = normalizeHost(byId('site-host').value.trim()); } catch { /* Still typing. */ }
    if (siteChoice.value && host) checkAccess([host]);
    byId('named-narrow').hidden = !siteChoice.value || !state()?.profiles.some(site => site.host === host && site.includeSubdomains);
    byId('site-named-hint').textContent = tr(siteChoice.value ? 'named_detach_hint' : 'named_select_help');
  }

  return { render, selectHost, beginRows: () => boxes.clear(), showSite, updateHint, assignTo, openBulk,
    selectedProfile: () => find(siteChoice.value) };
}
