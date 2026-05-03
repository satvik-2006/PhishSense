/**
 * PhishSense — Firefox Background Script (Fixed)
 * Fixes:
 *   1. URLhaus no longer requires an API key (it's a free public API)
 *   2. URLhaus response parsing fixed (query_status === 'is_host', not 'ok')
 *   3. Message listener uses Promise-return pattern for Firefox MV3 compatibility
 *   4. Expanded safeDomains to reduce false-positive cautions on hover
 *   5. Keyword scoring reduced from 8→5 to prevent legit sites triggering caution
 */

// ---------- URL Classifier ----------
function classifyURL(url) {
  try {
    const urlObj   = new URL(url);
    const hostname = urlObj.hostname.toLowerCase();
    const fullUrl  = url.toLowerCase();
    let score      = 0;
    const signals  = [];

    // ── Whitelist: expanded safe domains ──────────────────────────────
    const safeDomains = new Set([
      'google.com','gmail.com','youtube.com','googleapis.com',
      'github.com','github.io','githubusercontent.com',
      'stackoverflow.com','stackexchange.com',
      'wikipedia.org','wikimedia.org',
      'microsoft.com','live.com','outlook.com','hotmail.com',
      'bing.com','azure.com','office.com','microsoftonline.com',
      'apple.com','icloud.com',
      'facebook.com','instagram.com','twitter.com','x.com',
      'linkedin.com','reddit.com','tiktok.com',
      'amazon.com','amazon.co.uk','amazon.de','amazon.fr',
      'ebay.com','ebay.co.uk',
      'paypal.com',
      'netflix.com','spotify.com','twitch.tv',
      'discord.com','slack.com',
      'bbc.com','bbc.co.uk','cnn.com','nytimes.com',
      'theguardian.com','reuters.com',
      'cloudflare.com','amazonaws.com','netlify.app',
      'vercel.app','heroku.com',
      'yahoo.com','wordpress.com','medium.com',
      'mozilla.org','firefox.com',
    ]);
    const baseDomain = hostname.split('.').slice(-2).join('.');
    if (safeDomains.has(baseDomain)) {
      return {
        score: 0, level: 'safe', signals: [],
        verdict: 'Recognized legitimate domain.',
        breakdown: { structural: 0, content: 0, entropy: 0, trust: -30, dom: 0 }
      };
    }

    // ── Structural checks ──────────────────────────────────────────────
    if (url.length > 75)  score += 6;
    if (url.length > 120) score += 5;
    if (hostname.includes('@'))    score += 20;
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(hostname)) score += 18;
    if (hostname.includes('xn--')) score += 20;
    if (urlObj.port && !['80','443'].includes(urlObj.port)) score += 7;
    if ((hostname.match(/\./g)||[]).length > 4) score += 6;
    if ((hostname.match(/-/g)||[]).length > 2)  score += 5;

    // ── Keyword checks (5 pts each, reduced from 8 to cut false positives) ──
    const suspiciousKeywords = [
      'login','verify','secure','update','reset','account',
      'bank','paypal','suspended','confirm','urgent'
    ];
    score += suspiciousKeywords.filter(kw => fullUrl.includes(kw)).length * 5;

    // ── Risky TLDs ─────────────────────────────────────────────────────
    const riskyTLDs = new Set([
      '.tk','.ml','.ga','.cf','.xyz','.top',
      '.win','.download','.stream','.loan','.click'
    ]);
    const tld = '.' + hostname.split('.').pop();
    if (riskyTLDs.has(tld)) score += 12;

    if (urlObj.search.length > 200) score += 5;

    const finalScore = Math.max(0, Math.min(100, Math.round(score)));
    const level = finalScore >= 70 ? 'dangerous'
                : finalScore >= 45 ? 'suspicious'
                : finalScore >= 20 ? 'caution'
                : 'safe';

    return {
      score: finalScore, level, signals,
      verdict: finalScore === 0
        ? 'No significant phishing indicators detected.'
        : `Risk score: ${finalScore}`,
      breakdown: {
        structural: Math.round(score * 0.4),
        content:    Math.round(score * 0.3),
        entropy:    0, trust: 0, dom: 0
      }
    };
  } catch (e) {
    return {
      score: 0, level: 'safe', signals: [], verdict: 'Invalid URL',
      breakdown: { structural: 0, content: 0, entropy: 0, trust: 0, dom: 0 }
    };
  }
}

// ---------- URLhaus Reputation Check (FREE — no API key required) ----------
const URLHAUS_API = 'https://urlhaus-api.abuse.ch/v1/url/';

async function checkReputation(url) {
  try {
    const response = await fetch(URLHAUS_API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ url }).toString(),
    });
    if (!response.ok) throw new Error(`URLhaus HTTP ${response.status}`);
    const data = await response.json();

    // URLhaus query_status values:
    //   'is_url'    = This exact URL is listed as malicious (primary match)
    //   'is_host'   = The hostname is known malicious (host-level match)
    //   'no_results'= Not found / clean
    const isMalicious = data.query_status === 'is_url' || data.query_status === 'is_host';
    return {
      available:      true,
      queryStatus:    data.query_status,
      threat:         data.threat    || null,
      urlStatus:      data.url_status || null,
      isMalicious,
      reputationRisk: isMalicious ? 95 : 0,
    };
  } catch (err) {
    console.error('URLhaus check failed:', err);
    return { available: false, reason: err.message, reputationRisk: 0, isMalicious: false };
  }
}

// ---------- Browser shim (Firefox-first) ----------
const _b = (typeof browser !== 'undefined') ? browser : chrome;

const storageGet = keys => _b.storage.local.get(keys);
const storageSet = obj  => _b.storage.local.set(obj);
const syncGet    = keys => _b.storage.sync.get(keys);

function setBadgeColor(tabId, color) {
  return (_b.action || _b.browserAction).setBadgeBackgroundColor({ tabId, color });
}
function setBadgeText(tabId, text) {
  return (_b.action || _b.browserAction).setBadgeText({ tabId, text });
}

// ---------- State ----------
const tabResults    = new Map();
const analysisQueue = new Set();
let blocklistCache  = new Set();
let blocklistReady  = refreshBlocklistCache();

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

function updateCachedBlocklist(blocklist = []) {
  blocklistCache = new Set(blocklist.map(normalizeDomain).filter(Boolean));
}

async function refreshBlocklistCache() {
  const data = await storageGet('blocklist').catch(() => ({ blocklist: [] }));
  updateCachedBlocklist(data.blocklist || []);
}

function domainMatchesBlockedDomain(hostname, blockedDomain) {
  const host = normalizeDomain(hostname);
  const blocked = normalizeDomain(blockedDomain);
  return !!host && !!blocked && (host === blocked || host.endsWith(`.${blocked}`));
}

function getBlockedDomainForUrl(url) {
  if (!isSupportedWebUrl(url)) return '';
  const hostname = getHostname(url);
  if (!hostname) return '';
  for (const blockedDomain of blocklistCache) {
    if (domainMatchesBlockedDomain(hostname, blockedDomain)) return blockedDomain;
  }
  return '';
}

async function getBlockedDomainForUrlAsync(url) {
  await blocklistReady;
  return getBlockedDomainForUrl(url);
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
    url,
    tabId,
    classification: {
      score: 100,
      level: 'dangerous',
      signals: [{ signal: 'Domain is on your blocklist', points: 100, category: 'blocklist' }],
      verdict: 'Domain is on your PhishSense blocklist.',
      breakdown: { structural: 0, content: 0, entropy: 0, trust: 0, dom: 100 },
    },
    reputation: null,
    apiAnalysis: 'Navigation blocked by PhishSense.',
    finalScore: 100,
    finalLevel: 'dangerous',
    timestamp: Date.now(),
    status: 'blocklisted',
    blockedHostname: hostname,
  };
}

async function redirectTabToBlockedPage(tabId, url, hostname) {
  if (!tabId || !isSupportedWebUrl(url)) return false;
  const result = createBlocklistedResult(tabId, url, hostname);
  tabResults.set(tabId, result);
  updateBadge(tabId, 'dangerous', 100);
  await saveToHistory(url, 100, 'dangerous');
  await _b.tabs.update(tabId, { url: buildBlockedPageUrl(url, hostname) }).catch(() => {});
  return true;
}

async function blockMatchingOpenTabs() {
  await blocklistReady;
  const tabs = await _b.tabs.query({}).catch(() => []);
  await Promise.all((tabs || []).map(async tab => {
    const blockedDomain = getBlockedDomainForUrl(tab.url);
    if (blockedDomain) await redirectTabToBlockedPage(tab.id, tab.url, blockedDomain);
  }));
}

_b.storage.onChanged?.addListener((changes, areaName) => {
  if (areaName !== 'local' || !changes.blocklist) return;
  updateCachedBlocklist(changes.blocklist.newValue || []);
});

try {
  _b.webRequest?.onBeforeRequest.addListener(
    details => {
      const blockedDomain = getBlockedDomainForUrl(details.url);
      if (!blockedDomain) return {};
      if (details.tabId >= 0) {
        tabResults.set(details.tabId, createBlocklistedResult(details.tabId, details.url, blockedDomain));
        updateBadge(details.tabId, 'dangerous', 100);
        saveToHistory(details.url, 100, 'dangerous');
      }
      return { redirectUrl: buildBlockedPageUrl(details.url, blockedDomain) };
    },
    { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] },
    ['blocking']
  );
} catch (err) {
  console.warn('[PhishSense] Blocking webRequest redirect unavailable:', err);
}

// ---------- Tab Events ----------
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

// ---------- Main Analysis ----------
async function analyzeTab(tabId, url) {
  if (analysisQueue.has(tabId)) return;
  analysisQueue.add(tabId);
  try {
    const blockedDomain = await getBlockedDomainForUrlAsync(url);
    if (blockedDomain) {
      await redirectTabToBlockedPage(tabId, url, blockedDomain);
      return;
    }

    const classification = classifyURL(url);
    const reputation     = await checkReputation(url);

    let apiAnalysis = 'No reputation data available.';
    if (reputation.available) {
      apiAnalysis = reputation.isMalicious
        ? '🚨 URLhaus database match: This URL is flagged as malicious.'
        : 'No threats reported by URLhaus.';
    }

    let finalScore = classification.score;
    if (reputation.isMalicious) {
      finalScore = 95;
    } else if (reputation.reputationRisk > 0) {
      finalScore = Math.min(100, classification.score * 0.6 + reputation.reputationRisk * 0.4);
    }

    const finalLevel = scoreToLevel(finalScore);
    const result = {
      url, tabId, classification, reputation, apiAnalysis,
      finalScore:  Math.round(finalScore),
      finalLevel,
      timestamp:   Date.now(),
      status:      'complete'
    };

    tabResults.set(tabId, result);
    updateBadge(tabId, finalLevel, Math.round(finalScore));
    saveToHistory(url, Math.round(finalScore), finalLevel);
    try { _b.runtime.sendMessage({ type: 'ANALYSIS_COMPLETE', tabId, result }); } catch {}
  } finally {
    analysisQueue.delete(tabId);
  }
}

// ---------- Badge ----------
function updateBadge(tabId, level, score) {
  const colors = {
    safe:       [76,175,80,255],
    caution:    [255,193,7,255],
    suspicious: [255,152,0,255],
    dangerous:  [244,67,54,255],
  };
  setBadgeColor(tabId, colors[level] || [120,120,120,255]);
  setBadgeText(tabId, level === 'safe' ? '' : String(score));
}

// ---------- History ----------
async function saveToHistory(url, score, level) {
  try {
    const hostname = new URL(url).hostname;
    const data     = await storageGet('phishHistory');
    const history  = data.phishHistory || [];
    await storageSet({ phishHistory: [{ url, hostname, score, level, timestamp: Date.now() }, ...history].slice(0, 500) });
  } catch {}
}

// ---------- Message Listener — Firefox pattern: RETURN A PROMISE ----------
_b.runtime.onMessage.addListener((message, sender) => {

  switch (message.type) {

    case 'GET_RESULT':
      return Promise.resolve(tabResults.get(message.tabId) || null);

    case 'ANALYZE_URL':
      // Return Promise directly — this is the correct Firefox MV3 pattern
      return (async () => {
        const blockedDomain = await getBlockedDomainForUrlAsync(message.url);
        if (blockedDomain) {
          return {
            score: 100,
            level: 'dangerous',
            verdict: 'Blocked by PhishSense: this domain is on your blocklist.',
            signals: [{ signal: 'Domain is on your blocklist', points: 100, category: 'blocklist' }],
            reputationRisk: 100,
          };
        }

        const classification = classifyURL(message.url);
        let result = {
          ...classification,
          score:          typeof classification.score === 'number' ? classification.score : 0,
          level:          classification.level || 'safe',
          verdict:        classification.verdict || 'No verdict.',
          signals:        classification.signals || [],
          reputationRisk: 0,
        };
        try {
          const reputation = await checkReputation(message.url);
          if (reputation.available && reputation.isMalicious) {
            result = {
              ...result,
              score:          95,
              level:          'dangerous',
              verdict:        '🚨 URLhaus database match: This URL is known malicious.',
              signals:        [...result.signals, { signal: 'URLhaus database match', points: 35, category: 'reputation' }],
              reputationRisk: 95,
            };
          }
        } catch (e) { console.error('Hover reputation check error:', e); }
        result.score = Math.max(0, Math.min(100, typeof result.score === 'number' ? Math.round(result.score) : 0));
        return result;
      })();

    case 'GET_HISTORY':
      return storageGet('phishHistory').then(d => d.phishHistory || []);

    case 'CLEAR_HISTORY':
      return storageSet({ phishHistory: [] }).then(() => ({ ok: true }));

    case 'GET_LISTS':
      return storageGet(['blocklist','safelist']).then(d => ({
        blocklist: d.blocklist || [],
        safelist:  d.safelist  || [],
      }));

    case 'ADD_TO_BLOCKLIST':
      return (async () => {
        const hostname = normalizeDomain(message.hostname || getHostname(message.url));
        if (!hostname) return { ok: false, error: 'Missing hostname' };
        const data = await storageGet('blocklist');
        const updated = [...new Set([...(data.blocklist || []).map(normalizeDomain), hostname].filter(Boolean))];
        await storageSet({ blocklist: updated });
        updateCachedBlocklist(updated);
        await blockMatchingOpenTabs();
        return { ok: true, hostname };
      })();

    case 'ADD_TO_SAFELIST':
      return storageGet('safelist').then(d => {
        const updated = [...new Set([...(d.safelist||[]).map(normalizeDomain), normalizeDomain(message.hostname)])].filter(Boolean);
        return storageSet({ safelist: updated });
      });

    case 'CHECK_BLOCKED_URL':
      return (async () => {
        const blockedDomain = await getBlockedDomainForUrlAsync(message.url);
        return {
          blocked: !!blockedDomain,
          hostname: blockedDomain || '',
          redirectUrl: blockedDomain ? buildBlockedPageUrl(message.url, blockedDomain) : '',
        };
      })();

    case 'BLOCK_CURRENT_PAGE':
      return (async () => {
        const tabId = message.tabId ?? sender?.tab?.id;
        const blockedDomain = await getBlockedDomainForUrlAsync(message.url);
        if (typeof tabId !== 'number' || !blockedDomain) return { ok: false };
        await redirectTabToBlockedPage(tabId, message.url, blockedDomain);
        return { ok: true };
      })();
  }

  return false;
});

// ---------- Helpers ----------
function scoreToLevel(score) {
  if (score >= 70) return 'dangerous';
  if (score >= 45) return 'suspicious';
  if (score >= 20) return 'caution';
  return 'safe';
}

console.log('PhishSense Firefox background loaded (fixed)');
