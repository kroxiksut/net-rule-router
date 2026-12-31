import { createController } from './controller.js';
import { createNativeConnection } from './native-connection.js';
import { SITE_EXCEPTION_ALARM } from './temporary-sites.js';

const api = globalThis.browser || globalThis.chrome;
const controller = (async () => {
  const response = await fetch(api.runtime.getURL('policy.wasm'));
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer());
  const platform = await api.runtime.getPlatformInfo?.().catch(() => null);
  const connection = createNativeConnection(api, platform?.os);
  const result = createController(api, instance.exports.resolve_mode, {
    webRtc: !api.runtime.getURL('').startsWith('moz-extension:'),
  }, connection);
  connection.onUnavailable(() => result.resetSiteDecisions().catch(() => {}));
  if (api.storage.local.setAccessLevel) {
    await api.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  }
  // A failed recovery must leave settings accessible for an explicit repair.
  await result.recover().catch(() => {});
  const tabs = await api.tabs.query({});
  for (const tab of tabs) if (!tab.incognito) result.trackSite(tab.id, tab.url, false);
  void result.refreshRegionalConnection().catch(() => {});
  return result;
})();

// Chromium clears legacy user script registrations on update. Starting the
// controller restores saved site zones through scripting and waits for NRR.
api.runtime.onInstalled.addListener(() => { void controller.catch(() => {}); });

api.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === 'regional-profile') {
    void controller.then(value => value.refreshRegionalConnection()).catch(() => {});
  } else if (alarm.name === SITE_EXCEPTION_ALARM) {
    void controller.then(value => value.expireSiteExceptions()).catch(() => {});
  }
});
function permissionsChanged(change, removed) {
  void controller.then(value => value.permissionsChanged(change, removed)).catch(() => {});
}
api.permissions.onAdded?.addListener(change => permissionsChanged(change, false));
api.permissions.onRemoved.addListener(change => permissionsChanged(change, true));
api.webNavigation.onBeforeNavigate.addListener(details => {
  if (details.frameId === 0 && details.tabId >= 0) {
    void controller.then(value => value.trackSite(details.tabId, details.url)).catch(() => {});
  }
});
api.tabs.onRemoved.addListener(tabId => {
  void controller.then(value => value.trackSite(tabId, '')).catch(() => {});
});

api.runtime.onMessage.addListener((message, sender, reply) => {
  controller.then(value => value.handle(message, sender))
    .then(reply, error => reply({ ok: false, error: error.message || 'apply_failed' }));
  return true;
});
