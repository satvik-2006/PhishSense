/**
 * PhishSense — Reputation API Module v2 (Chrome + Firefox)
 *
 * Integrates VirusTotal and URLhaus for known malicious URL checks.
 * Uses psAPI polyfill or raw chrome/browser API.
 */

const VT_API_BASE   = 'https://www.virustotal.com/api/v3';
const URLHAUS_API   = 'https://urlhaus-api.abuse.ch/v1/url/';

const reputationCache = new Map();
const CACHE_TTL = 1000 * 60 * 30; // 30 minutes

// Cross-browser storage helper
const _b = (typeof browser !== 'undefined') ? browser : (typeof chrome !== 'undefined' ? chrome : null);

function syncGet(keys) {
  if (!_b) return Promise.resolve({});
  if (typeof browser !== 'undefined') return browser.storage.sync.get(keys);
  return new Promise(r => chrome.storage.sync.get(keys, r));
}

async function getAPIKeys() {
  const result = await syncGet(['virusTotalKey', 'urlhausKey']);
  return {
    virusTotalKey: result.virusTotalKey || '',
    urlhausKey:    result.urlhausKey    || '',
  };
}

async function checkVirusTotal(url, apiKey) {
  if (!apiKey) return { available: false, reason: 'No API key configured' };
  try {
    const urlId = btoa(url).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    const response = await fetch(`${VT_API_BASE}/urls/${urlId}`, {
      headers: { 'x-apikey': apiKey },
    });
    if (response.status === 404) return { available: true, known: false, malicious: 0, suspicious: 0, harmless: 0 };
    if (!response.ok) throw new Error(`VT API error: ${response.status}`);

    const data  = await response.json();
    const stats = data.data?.attributes?.last_analysis_stats || {};
    return {
      available: true, known: true,
      malicious:  stats.malicious  || 0,
      suspicious: stats.suspicious || 0,
      harmless:   stats.harmless   || 0,
      undetected: stats.undetected || 0,
      totalEngines: Object.values(stats).reduce((s, v) => s + v, 0),
      permalink: `https://www.virustotal.com/gui/url/${urlId}`,
    };
  } catch (err) {
    return { available: false, reason: err.message };
  }
}

async function checkURLhaus(url, apiKey) {
  if (!apiKey) return { available: false, reason: 'No URLhaus API key configured' };
  try {
    const params = new URLSearchParams({ url });
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (apiKey) headers['X-API-Key'] = apiKey;
    const response = await fetch(URLHAUS_API, {
      method: 'POST',
      headers,
      body: params.toString(),
    });
    if (!response.ok) throw new Error(`URLhaus API error: ${response.status}`);
    const data = await response.json();
    return {
      available: true,
      queryStatus: data.query_status,
      urlData: data.url || null,
      isMalicious: data.query_status === 'ok' && !!data.url,
    };
  } catch (err) {
    return { available: false, reason: err.message };
  }
}

export async function checkReputation(url) {
  const cacheKey = url.toLowerCase().trim();
  const cached   = reputationCache.get(cacheKey);
  if (cached && Date.now() - cached.timestamp < CACHE_TTL) {
    return { ...cached.data, cached: true };
  }

  const { virusTotalKey, urlhausKey } = await getAPIKeys();
  const [vtResult, uhResult] = await Promise.all([
    checkVirusTotal(url, virusTotalKey),
    checkURLhaus(url, urlhausKey),
  ]);

  let reputationRisk = 0;
  if (vtResult.available && vtResult.known) {
    const ratio = vtResult.malicious / Math.max(vtResult.totalEngines, 1);
    reputationRisk = Math.max(reputationRisk, Math.round(ratio * 100));
    if (vtResult.malicious > 0)  reputationRisk = Math.max(reputationRisk, 60);
    if (vtResult.malicious >= 5) reputationRisk = Math.max(reputationRisk, 85);
  }
  if (uhResult.available && uhResult.isMalicious) reputationRisk = Math.max(reputationRisk, 95);

  const result = {
    virusTotal: vtResult,
    urlhaus: uhResult,
    reputationRisk,
    hasAPIKeys: !!(virusTotalKey || urlhausKey),
    timestamp: Date.now(),
  };
  reputationCache.set(cacheKey, { data: result, timestamp: Date.now() });
  return { ...result, cached: false };
}

export async function saveAPIKeys(virusTotalKey, urlhausKey) {
  if (!_b) return;
  if (typeof browser !== 'undefined') return browser.storage.sync.set({ virusTotalKey, urlhausKey });
  return new Promise(r => chrome.storage.sync.set({ virusTotalKey, urlhausKey }, r));
}
