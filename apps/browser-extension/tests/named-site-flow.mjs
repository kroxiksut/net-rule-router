// Runs in the options document of a disposable browser profile. No optional
// permission is needed to store a zone or select the browser's own language.
export async function namedSiteFlow() {
  const api = globalThis.browser ?? globalThis.chrome;
  const byId = id => document.getElementById(id);
  const state = async () => (await api.runtime.sendMessage({ type: 'getState' })).state;
  const wait = async (label, condition) => {
    for (let n = 0; n < 60; n++) {
      if (await condition()) return;
      await new Promise(resolve => setTimeout(resolve, 40));
    }
    throw new Error(label + ': ' + (document.querySelector('form:not([hidden]) :invalid')?.id
      || byId('notice')?.textContent || 'timed out'));
  };
  const change = (id, value, type = 'input') => {
    byId(id).value = value;
    byId(id).dispatchEvent(new Event(type, { bubbles: true }));
  };
  const navigate = async id => {
    location.hash = id;
    await wait(id, () => !byId(id).hidden);
  };
  try {
    await navigate('named-profiles');
    byId('named-add').click();
    change('named-name', 'Toronto');
    change('named-mode', 'manual', 'change');
    change('named-choice', 'fr-CA', 'change');
    change('named-zone', 'America/Toronto');
    byId('named-save').click();
    await wait('save profile', () => byId('named-form').hidden && byId('named-list').children.length === 1);
    const [saved] = (await state()).namedProfiles;
    if (saved.timezone !== 'America/Toronto' || saved.language !== 'fr-CA') throw new Error('lost values');
    byId('named-add').click();
    change('named-name', 'Browser');
    change('named-mode', 'system', 'change');
    byId('named-save').click();
    await wait('save system', () => byId('named-form').hidden && byId('named-list').children.length === 2);
    const id = (await state()).namedProfiles[1].id;
    await navigate('site-profiles');
    byId('assign-sites').click();
    change('assign-choice', id, 'change');
    change('assign-hosts', 'one.example.test, two.example.test');
    if (byId('assign-preview').children.length !== 2) throw new Error('missing preview');
    byId('assign-apply').click();
    await wait('assign two', () => byId('assign-form').hidden && byId('profile-list').children.length === 2);
    if (!(await state()).profiles.every(site => site.namedProfileId === id)) throw new Error('missing links');
    await navigate('named-profiles');
    byId('named-list').children[1].querySelectorAll('button')[1].click();
    change('named-name', 'Local group');
    byId('named-save').click();
    await wait('rename', () => byId('named-form').hidden && byId('named-list').textContent.includes('Local group'));
    await navigate('site-profiles');
    change('profile-search', 'local group');
    if (byId('profile-list').children.length !== 2) throw new Error('search lost group');
    const grants = await api.permissions.getAll();
    const final = await state();
    if (final.pending || final.profiles.length !== 2 || grants.origins.length
        || grants.permissions.some(value => ['privacy', 'nativeMessaging'].includes(value))) {
      throw new Error('unexpected pending changes or permission');
    }
    return 'linked';
  } catch (error) {
    return String(error.message);
  }
}
