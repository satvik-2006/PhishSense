/**
 * PhishSense — Browser API Polyfill
 * Normalises chrome.* vs browser.* so the extension runs on
 * both Chrome (MV3) and Firefox (MV2/MV3).
 *
 * In Firefox, the global is `browser` (Promise-based).
 * In Chrome, the global is `chrome` (callback-based).
 * We expose a unified `ps` global that always returns Promises.
 */

(function () {
  'use strict';

  // Firefox already has a Promise-based `browser` object.
  // Chrome only has `chrome` with callbacks.
  // We normalise everything under window.ps (PhishSense API).

  const _chrome = typeof chrome !== 'undefined' ? chrome : null;
  const _browser = typeof browser !== 'undefined' ? browser : null;
  const base = _browser || _chrome;

  if (!base) {
    console.warn('[PhishSense] No browser extension API detected');
    return;
  }

  // Helper: wrap a callback-based chrome API call in a Promise
  function promisify(fn, ...args) {
    if (_browser) {
      // Firefox: already returns a Promise
      try {
        const result = fn(...args);
        return result instanceof Promise ? result : Promise.resolve(result);
      } catch (e) {
        return Promise.reject(e);
      }
    }
    // Chrome: wrap callback
    return new Promise((resolve, reject) => {
      fn(...args, (result) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
        } else {
          resolve(result);
        }
      });
    });
  }

  window.psAPI = {
    // runtime
    sendMessage: (msg) => promisify(base.runtime.sendMessage.bind(base.runtime), msg),
    onMessage: base.runtime.onMessage,

    // tabs
    queryTabs: (q) => promisify(base.tabs.query.bind(base.tabs), q),
    updateTab: (id, props) => promisify(base.tabs.update.bind(base.tabs), id, props),

    // storage
    storageGet: (keys) => promisify(base.storage.local.get.bind(base.storage.local), keys),
    storageSet: (obj) => promisify(base.storage.local.set.bind(base.storage.local), obj),
    syncGet: (keys) => promisify(base.storage.sync.get.bind(base.storage.sync), keys),
    syncSet: (obj) => promisify(base.storage.sync.set.bind(base.storage.sync), obj),

    // action (MV3) vs browserAction (MV2/Firefox)
    action: base.action || base.browserAction,

    // notifications
    createNotification: (id, opts) =>
      promisify(base.notifications.create.bind(base.notifications), id, opts),

    // alarms
    alarms: base.alarms,

    // raw base (escape hatch)
    raw: base,
  };
})();
