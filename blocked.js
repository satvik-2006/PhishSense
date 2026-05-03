(function () {
  'use strict';

  const rawApi = (typeof browser !== 'undefined') ? browser : chrome;

  const params = new URLSearchParams(window.location.search);
  const host = normalizeDomain(params.get('host') || '');
  const originalUrl = params.get('url') || '';

  const hostEl = document.getElementById('blocked-host');
  const urlEl = document.getElementById('blocked-url');
  const safeTabBtn = document.getElementById('btn-safe-tab');
  const goBackBtn = document.getElementById('btn-go-back');
  const unblockBtn = document.getElementById('btn-unblock');

  hostEl.textContent = host || 'Unknown domain';
  urlEl.textContent = originalUrl || 'Unavailable';

  safeTabBtn.addEventListener('click', () => {
    openNewTab();
  });

  goBackBtn.addEventListener('click', () => {
    if (history.length > 1) {
      history.back();
      return;
    }
    const newTabUrl = typeof browser !== 'undefined' ? 'about:newtab' : 'chrome://newtab/';
    updateCurrentTab(newTabUrl);
  });

  unblockBtn.addEventListener('click', async () => {
    if (!host) return;
    const data = await storageGet('blocklist');
    const updated = (data.blocklist || []).filter(domain => normalizeDomain(domain) !== host);
    await storageSet({ blocklist: updated });
    unblockBtn.textContent = 'Block removed';
    unblockBtn.disabled = true;
  });

  function updateCurrentTab(url) {
    try {
      return rawApi.tabs.update({ url });
    } catch {
      return null;
    }
  }

  async function openNewTab() {
    try {
      await rawApi.tabs.create({ active: true });
    } catch {
      const fallbackUrl = typeof browser !== 'undefined' ? 'about:blank' : 'chrome://newtab/';
      updateCurrentTab(fallbackUrl);
    }
  }

  function storageGet(keys) {
    if (window.psAPI) return window.psAPI.storageGet(keys);
    if (typeof browser !== 'undefined') return browser.storage.local.get(keys);
    return new Promise(resolve => chrome.storage.local.get(keys, resolve));
  }

  function storageSet(value) {
    if (window.psAPI) return window.psAPI.storageSet(value);
    if (typeof browser !== 'undefined') return browser.storage.local.set(value);
    return new Promise(resolve => chrome.storage.local.set(value, resolve));
  }

  function normalizeDomain(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (!raw) return '';
    try {
      const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`);
      return parsed.hostname.replace(/^www\./, '');
    } catch {
      return raw.replace(/^https?:\/\//, '').split('/')[0].replace(/^www\./, '');
    }
  }
})();
