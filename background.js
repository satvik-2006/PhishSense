/**
 * PhishSense — Background Service Worker v2 (Chrome MV3 / Firefox MV3)
 *
 * Uses window.psAPI polyfill where possible;
 * falls back to chrome.* directly for service-worker contexts
 * where the polyfill script isn't loaded.
 *
 * NOTE: In a service worker, window is undefined. We use
 * globalThis.chrome / globalThis.browser directly.
 */

import { classifyURL } from './ml/classifier.js';
import { checkReputation } from './api/reputationCheck.js';

// ── Browser compat shim (service worker doesn't load browser-polyfill.js) ──
const _b = (typeof browser !== 'undefined') ? browser : chrome;
const isFirefox = typeof browser !== 'undefined';

function storageGet(keys) {
  if (isFirefox) return _b.storage.local.get(keys);
  return new Promise(r => _b.storage.local.get(keys, r));
}
function storageSet(obj) {
  if (isFirefox) return _b.storage.local.set(obj);
  return new Promise(r => _b.storage.local.set(obj, r));
}
function syncGet(keys) {
  if (isFirefox) return _b.storage.sync.get(keys);
  return new Promise(r => _b.storage.sync.get(keys, r));
}
function setBadgeColor(tabId, color) {
  const action = _b.action || _b.browserAction;
  return action.setBadgeBackgroundColor({ tabId, color });
}
function setBadgeText(tabId, text) {
  const action = _b.action || _b.browserAction;
  return action.setBadgeText({ tabId, text });
}
function sendMessageSafe(msg) {
  try {
    _b.runtime.sendMessage(msg).catch?.(() => {});
  } catch {}
}

function tabsQuery(queryInfo) {
  if (isFirefox) return _b.tabs.query(queryInfo);
  return new Promise(r => _b.tabs.query(queryInfo, r));
}

function tabsUpdate(tabId, props) {
  if (isFirefox) return _b.tabs.update(tabId, props);
  return new Promise(r => _b.tabs.update(tabId, props, r));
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

function isSupportedWebUrl(url) {
  return /^https?:\/\//i.test(String(url || ''));
}

function getHostname(url) {
  try {
    return normalizeDomain(new URL(url).hostname);
  } catch {
    return '';
  }
}

function domainMatchesBlockedDomain(hostname, blockedDomain) {
  const host = normalizeDomain(hostname);
  const blocked = normalizeDomain(blockedDomain);
  return !!host && !!blocked && (host === blocked || host.endsWith(`.${blocked}`));
}

async function getBlockedDomainForUrlAsync(url) {
  if (!isSupportedWebUrl(url)) return '';
  const hostname = getHostname(url);
  if (!hostname) return '';
  const { blocklist = [] } = await storageGet('blocklist');
  return (blocklist || []).map(normalizeDomain).find(domain => domainMatchesBlockedDomain(hostname, domain)) || '';
}

function buildBlockedPageUrl(originalUrl, blockedDomain) {
  const params = new URLSearchParams({
    host: normalizeDomain(blockedDomain),
    url: originalUrl,
  });
  return _b.runtime.getURL(`blocked.html?${params.toString()}`);
}

function createBlocklistedResult(tabId, url, hostname) {
  return {
    url, tabId, finalScore: 100, finalLevel: 'dangerous',
    classification: {
      score: 100,
      level: 'dangerous',
      signals: [{ signal: 'Domain is on your blocklist', points: 100, category: 'blocklist' }],
      verdict: 'Domain is on your PhishSense blocklist.',
      breakdown: { dom: 100 },
    },
    reputation: null,
    domReport: null,
    status: 'blocklisted',
    blockedHostname: hostname,
    timestamp: Date.now(),
  };
}

async function redirectTabToBlockedPage(tabId, url, hostname) {
  if (!tabId || !isSupportedWebUrl(url)) return false;
  const blocked = createBlocklistedResult(tabId, url, hostname);
  tabResults.set(tabId, blocked);
  updateBadge(tabId, 'dangerous', 100);
  await saveToHistory(url, 100, 'dangerous');
  await tabsUpdate(tabId, { url: buildBlockedPageUrl(url, hostname) }).catch(() => {});
  return true;
}

async function blockMatchingOpenTabs() {
  const tabs = await tabsQuery({}).catch(() => []);
  await Promise.all((tabs || []).map(async tab => {
    const blockedDomain = await getBlockedDomainForUrlAsync(tab.url);
    if (blockedDomain) await redirectTabToBlockedPage(tab.id, tab.url, blockedDomain);
  }));
}

// ── In-memory state ────────────────────────────────────────────────────────
const tabResults    = new Map();
const analysisQueue = new Set();

// ── Tab navigation listener ────────────────────────────────────────────────
_b.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const url = changeInfo.url || tab.url;
  if (!url || !isSupportedWebUrl(url)) return;

  const blockedDomain = await getBlockedDomainForUrlAsync(url);
  if (blockedDomain) {
    await redirectTabToBlockedPage(tabId, url, blockedDomain);
    return;
  }

  if (changeInfo.status !== 'complete') return;
  await analyzeTab(tabId, url);
});

_b.tabs.onActivated.addListener(({ tabId }) => {
  sendMessageSafe({ type: 'TAB_SWITCHED', tabId });
});

// ── Analysis pipeline ──────────────────────────────────────────────────────
async function analyzeTab(tabId, url) {
  if (analysisQueue.has(tabId)) return;
  analysisQueue.add(tabId);

  try {
    // Check user's custom safe/block lists first
    const { blocklist = [], safelist = [] } = await storageGet(['blocklist', 'safelist']);
    let hostname = '';
    try { hostname = normalizeDomain(new URL(url).hostname); } catch {}

    const blockedDomain = (blocklist || []).map(normalizeDomain).find(domain => domainMatchesBlockedDomain(hostname, domain));
    if (blockedDomain) {
      await redirectTabToBlockedPage(tabId, url, blockedDomain);
      return;
    }
    if (safelist.map(normalizeDomain).includes(hostname)) {
      const safe = {
        url, tabId, finalScore: 0, finalLevel: 'safe',
        classification: { score: 0, level: 'safe', signals: [], verdict: 'Domain is on your safelist.', breakdown: {} },
        reputation: null, domReport: null, status: 'safelisted', timestamp: Date.now(),
      };
      tabResults.set(tabId, safe);
      updateBadge(tabId, 'safe', 0);
      return;
    }

    // Step 1: Heuristic classification
    const classification = classifyURL(url);

    const preliminary = {
      url, tabId, classification,
      reputation: null, domReport: null,
      finalScore: classification.score,
      finalLevel: classification.level,
      timestamp: Date.now(), status: 'analyzing',
    };
    tabResults.set(tabId, preliminary);
    updateBadge(tabId, classification.level, classification.score);

    // Step 2: DOM scan
    let domReport = null;
    try {
      domReport = await _b.tabs.sendMessage(tabId, { type: 'SCAN_DOM' });
    } catch {}

    // Step 3: Reputation check (only if score >= 25 to save API quota)
    let reputation = null;
    if (classification.score >= 25) {
      reputation = await checkReputation(url).catch(err => ({ available: false, reason: err.message }));
    }

    // Step 4: Final combined score
    const finalClassification = classifyURL(url, domReport);
    let finalScore = finalClassification.score;

    if (reputation?.reputationRisk > 0) {
      finalScore = Math.min(100, finalScore * 0.6 + reputation.reputationRisk * 0.4);
    }

    const finalLevel = scoreToLevel(finalScore);

    const result = {
      url, tabId,
      classification: finalClassification,
      reputation, domReport,
      finalScore: Math.round(finalScore),
      finalLevel, timestamp: Date.now(), status: 'complete',
    };

    tabResults.set(tabId, result);
    updateBadge(tabId, finalLevel, Math.round(finalScore));

    if (finalLevel === 'dangerous') showDangerNotification(url, finalClassification.verdict, tabId);

    saveToHistory(url, Math.round(finalScore), finalLevel);
    sendMessageSafe({ type: 'ANALYSIS_COMPLETE', tabId, result });

  } finally {
    analysisQueue.delete(tabId);
  }
}

function updateBadge(tabId, level, score) {
  const colors = {
    safe:       [76, 175, 80, 255],
    caution:    [255, 193, 7, 255],
    suspicious: [255, 152, 0, 255],
    dangerous:  [244, 67, 54, 255],
    unknown:    [158, 158, 158, 255],
  };
  setBadgeColor(tabId, colors[level] || colors.unknown);
  setBadgeText(tabId, level === 'safe' ? '' : `${score}`);
}

function showDangerNotification(url, verdict, tabId) {
  syncGet('notificationsEnabled').then(({ notificationsEnabled }) => {
    if (notificationsEnabled === false) return;
    _b.notifications.create(`phish-alert-${tabId}`, {
      type: 'basic',
      iconUrl: 'icons/icon48.png',
      title: '⚠️ PhishSense: Phishing Detected',
      message: verdict || 'This page has been flagged as high-risk.',
      priority: 2,
    });
  });
}

_b.notifications.onClicked?.addListener((notifId) => {
  if (notifId.startsWith('phish-alert-')) {
    const tabId = parseInt(notifId.replace('phish-alert-', ''));
    _b.tabs.update(tabId, { url: isFirefox ? 'about:newtab' : 'chrome://newtab/' });
  }
});

async function saveToHistory(url, score, level) {
  const entry = { url, score, level, timestamp: Date.now(), hostname: new URL(url).hostname };
  const { phishHistory = [] } = await storageGet('phishHistory');
  await storageSet({ phishHistory: [entry, ...phishHistory].slice(0, 500) });
}

// ── Message handler ────────────────────────────────────────────────────────
_b.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message.type) {

    case 'GET_RESULT':
      sendResponse(tabResults.get(message.tabId) || null);
      break;

    case 'ANALYZE_URL': {
      getBlockedDomainForUrlAsync(message.url).then(blockedDomain => {
        if (blockedDomain) {
          sendResponse({
            score: 100,
            level: 'dangerous',
            verdict: 'Blocked by PhishSense: this domain is on your blocklist.',
            signals: [{ signal: 'Domain is on your blocklist', points: 100, category: 'blocklist' }],
            reputationRisk: 100,
          });
          return;
        }

        const result = classifyURL(message.url);
        sendResponse(result);
      });
      return true;
    }

    case 'GET_HISTORY':
      storageGet('phishHistory').then(({ phishHistory = [] }) => sendResponse(phishHistory));
      return true;

    case 'CLEAR_HISTORY':
      storageSet({ phishHistory: [] }).then(() => sendResponse({ ok: true }));
      return true;

    case 'ADD_TO_BLOCKLIST':
      storageGet('blocklist').then(({ blocklist = [] }) => {
        const hostname = normalizeDomain(message.hostname || getHostname(message.url));
        const updated = [...new Set([...(blocklist || []).map(normalizeDomain), hostname].filter(Boolean))];
        storageSet({ blocklist: updated })
          .then(() => blockMatchingOpenTabs())
          .then(() => sendResponse({ ok: true, hostname }));
      });
      return true;

    case 'ADD_TO_SAFELIST':
      storageGet('safelist').then(({ safelist = [] }) => {
        const hostname = normalizeDomain(message.hostname);
        const updated = [...new Set([...(safelist || []).map(normalizeDomain), hostname].filter(Boolean))];
        storageSet({ safelist: updated });
        sendResponse({ ok: true });
      });
      return true;

    case 'GET_LISTS':
      storageGet(['blocklist', 'safelist']).then(r => {
        sendResponse({ blocklist: r.blocklist || [], safelist: r.safelist || [] });
      });
      return true;

    case 'CHECK_BLOCKED_URL':
      getBlockedDomainForUrlAsync(message.url).then(blockedDomain => {
        sendResponse({
          blocked: !!blockedDomain,
          hostname: blockedDomain || '',
          redirectUrl: blockedDomain ? buildBlockedPageUrl(message.url, blockedDomain) : '',
        });
      });
      return true;

    case 'BLOCK_CURRENT_PAGE': {
      const tabId = message.tabId ?? sender?.tab?.id;
      getBlockedDomainForUrlAsync(message.url).then(blockedDomain => {
        if (typeof tabId !== 'number' || !blockedDomain) {
          sendResponse({ ok: false });
          return;
        }
        redirectTabToBlockedPage(tabId, message.url, blockedDomain)
          .then(() => sendResponse({ ok: true }));
      });
      return true;
    }
  }
  return false;
});

function scoreToLevel(s) {
  if (s >= 70) return 'dangerous';
  if (s >= 45) return 'suspicious';
  if (s >= 20) return 'caution';
  return 'safe';
}

_b.alarms.create('periodic-sync', { periodInMinutes: 60 });
_b.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === 'periodic-sync') console.log('[PhishSense] Periodic sync');
});

console.log('[PhishSense v2] Background service worker started');
