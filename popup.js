/**
 * PhishSense — Popup Controller (Firefox Fixed)
 * Fixes:
 *   1. All chrome.* replaced with browser.* (Firefox-native Promise API)
 *   2. renderResult is now async — uses await sendMessage for GET_LISTS
 *   3. Score gauge animation uses double-rAF instead of setTimeout for Firefox
 *   4. renderReputation handles background's flat reputation format correctly
 *   5. Breakdown bar animation uses double-rAF for reliable Firefox rendering
 *   6. loadSettings / renderListItems / promptAddDomain use browser.storage.*
 */

// ── Helpers ──────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);

const LEVEL_COLORS = {
  safe:       '#4caf50',
  caution:    '#ffc107',
  suspicious: '#ff9800',
  dangerous:  '#f44336'
};

// Single unified sendMessage using Firefox's native Promise-based browser API
function sendMessage(msg) {
  return browser.runtime.sendMessage(msg).catch(() => null);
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

function domainMatchesBlocklist(hostname, blocklist) {
  const host = normalizeDomain(hostname);
  return (blocklist || []).some(domain => {
    const blocked = normalizeDomain(domain);
    return !!blocked && (host === blocked || host.endsWith(`.${blocked}`));
  });
}

// ── Tab navigation ───────────────────────────────────────────────────────
document.querySelectorAll('.ps-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.ps-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.ps-panel').forEach(p => {
      p.classList.remove('active');
      p.classList.add('hidden');
    });
    tab.classList.add('active');
    const panel = $('tab-' + tab.dataset.tab);
    if (panel) {
      panel.classList.remove('hidden');
      panel.classList.add('active');
    }
    if (tab.dataset.tab === 'history')  loadHistory();
    if (tab.dataset.tab === 'lists')    loadLists();
    if (tab.dataset.tab === 'settings') loadSettings();
  });
});

// ── Main scan UI ─────────────────────────────────────────────────────────
async function init() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url || tab.url.startsWith('about:') || tab.url.startsWith('moz-extension://')) {
    showState('error');
    return;
  }

  showState('loading');

  let result = await sendMessage({ type: 'GET_RESULT', tabId: tab.id });

  if (!result) {
    // Background may still be analysing — wait and retry once
    await new Promise(r => setTimeout(r, 1400));
    result = await sendMessage({ type: 'GET_RESULT', tabId: tab.id });
  }

  // Fallback: background hasn't stored a result yet (slow URLhaus, tab was already
  // open before extension install, etc.) — run a fresh ANALYZE_URL and synthesise
  // a compatible result object so the popup never gets stuck on "Could not analyze".
  if (!result) {
    try {
      const analysis = await sendMessage({ type: 'ANALYZE_URL', url: tab.url });
      if (analysis) {
        const isMalicious = analysis.reputationRisk >= 60;
        result = {
          url:           tab.url,
          tabId:         tab.id,
          classification: analysis,
          reputation: {
            available:      true,
            isMalicious,
            reputationRisk: analysis.reputationRisk || 0,
            threat:         analysis.threat         || null,
          },
          apiAnalysis: isMalicious
            ? '🚨 URLhaus database match: This URL is known malicious.'
            : 'No threats reported by URLhaus.',
          finalScore:  analysis.score,
          finalLevel:  analysis.level,
          timestamp:   Date.now(),
          status:      'complete',
        };
      }
    } catch (e) {
      console.error('PhishSense fallback analysis failed:', e);
    }
  }

  renderResult(result, tab.url, tab.id);
}

async function renderResult(result, rawUrl, tabId) {
  if (!result) { showState('error'); return; }

  const { finalScore, finalLevel, classification } = result;

  const listsData = await sendMessage({ type: 'GET_LISTS' });
  const { blocklist = [], safelist = [] } = listsData || {};

  let hostname = '';
  try { hostname = normalizeDomain(new URL(rawUrl).hostname); } catch {}

  if (domainMatchesBlocklist(hostname, blocklist)) {
    $('blocked-host').textContent = hostname;
    showState('blocklisted');
    $('btn-unblock').onclick = async () => {
      const data    = await browser.storage.local.get('blocklist');
      const updated = (data.blocklist || []).filter(d => normalizeDomain(d) !== hostname);
      await browser.storage.local.set({ blocklist: updated });
      init();
    };
    return;
  }

  if (finalLevel === 'safe' && finalScore < 20 && !safelist.length) {
    $('safe-host').textContent = hostname;
    showState('safe');
    return;
  }

  showState('result');
  renderScoreGauge(finalScore, finalLevel);
  renderSignals(classification?.signals || []);
  renderBreakdown(classification?.breakdown || {});
  renderReputation(result.reputation);

  $('verdict-text').textContent =
    [classification?.verdict, result.apiAnalysis].filter(Boolean).join(' ');
  $('url-display').textContent = rawUrl.length > 60
    ? rawUrl.slice(0, 57) + '...'
    : rawUrl;

  $('btn-blocklist').onclick = async () => {
    const response = await sendMessage({ type: 'ADD_TO_BLOCKLIST', hostname, tabId, url: rawUrl });
    $('blocked-host').textContent = response?.hostname || hostname;
    showState('blocklisted');
    showToast('Domain blocked');
  };
  $('btn-safelist').onclick = async () => {
    await sendMessage({ type: 'ADD_TO_SAFELIST', hostname: normalizeDomain(hostname) });
    showToast('Domain trusted');
  };
}

// ── Score Gauge (Firefox-compatible animation) ───────────────────────────
function renderScoreGauge(score, level) {
  score = typeof score === 'number' && isFinite(score) ? score : 0;
  level = level || 'safe';
  const color    = LEVEL_COLORS[level] || '#8892a4';
  const fill     = $('gauge-fill');
  const totalArc = 188.5;
  const offset   = totalArc - (score / 100) * totalArc;

  // 1. Disable transition FIRST so the reset is instant
  fill.style.transition       = 'none';
  fill.style.stroke           = color;
  fill.style.strokeDashoffset = String(totalArc);

  // 2. Double rAF: first frame commits the style reset to the render pipeline,
  //    second frame starts the animation — this is the correct Firefox pattern.
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      fill.style.transition       = 'stroke-dashoffset 1.0s cubic-bezier(0.34,1.56,0.64,1), stroke 0.3s';
      fill.style.strokeDashoffset = String(offset);
    });
  });

  // Animate the score counter
  const scoreEl = $('score-number');
  let current = 0;
  const step  = score / 30;
  const timer = setInterval(() => {
    current = Math.min(current + step, score);
    scoreEl.textContent = Math.round(current);
    if (current >= score) clearInterval(timer);
  }, 20);

  const badge = $('risk-badge');
  badge.textContent = level.toUpperCase();
  badge.className   = `ps-risk-badge badge-${level}`;
}

// ── Signals ──────────────────────────────────────────────────────────────
function renderSignals(signals) {
  const container = $('signals-list');
  const relevant  = signals.filter(s => Math.abs(s.points) > 0).slice(0, 6);

  if (!relevant.length) {
    container.innerHTML = '<div class="ps-signal-item"><span class="ps-signal-name" style="color:#555e72">No significant signals detected</span></div>';
    return;
  }

  container.innerHTML = relevant.map(s => `
    <div class="ps-signal-item">
      <span class="ps-signal-name">${s.signal}</span>
      <span class="ps-signal-pts ${s.points < 0 ? 'positive' : ''}">
        ${s.points > 0 ? '+' : ''}${s.points}
      </span>
    </div>
  `).join('');
}

// ── Breakdown Bars (Firefox-compatible animation) ─────────────────────────
function renderBreakdown(bd) {
  const bars = [
    { label: 'Structure', val: bd.structural || 0, max: 60, color: '#ff9800' },
    { label: 'Content',   val: bd.content    || 0, max: 70, color: '#f44336' },
    { label: 'Entropy',   val: bd.entropy    || 0, max: 20, color: '#9c27b0' },
    { label: 'DOM',       val: bd.dom        || 0, max: 40, color: '#e91e63' },
    { label: 'Trust',     val: Math.abs(bd.trust || 0), max: 35, color: '#4caf50' },
  ];

  $('breakdown-bars').innerHTML = bars.map(b => {
    const pct   = Math.min((b.val / b.max) * 100, 100);
    const label = b.label === 'Trust' ? `−${b.val}` : `+${b.val}`;
    return `
      <div class="ps-bar-row">
        <span class="ps-bar-label">${b.label}</span>
        <div class="ps-bar-track">
          <div class="ps-bar-fill" style="width:0;background:${b.color}"
            data-target="${pct}%"></div>
        </div>
        <span class="ps-bar-val" style="color:${b.color}">${label}</span>
      </div>
    `;
  }).join('');

  // Double rAF ensures bars are in the DOM and browser has committed width:0
  // before the transition kicks in — required for reliable Firefox animation
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      document.querySelectorAll('.ps-bar-fill').forEach((bar, i) => {
        setTimeout(() => {
          bar.style.transition = 'width 0.6s ease';
          bar.style.width      = bar.dataset.target;
        }, i * 60); // stagger bars slightly for a nicer cascade effect
      });
    });
  });
}

// ── Reputation Row ────────────────────────────────────────────────────────
// Handles the flat reputation format returned by background-firefox.js:
//   { available, isMalicious, reputationRisk, queryStatus, threat, urlStatus }
function renderReputation(rep) {
  const row    = $('reputation-row');
  const status = $('rep-status');
  if (!rep?.available) return;

  row.classList.remove('hidden');

  if (rep.isMalicious || rep.reputationRisk >= 60) {
    const label = rep.threat ? `⚠ ${rep.threat}` : '⚠ Flagged malicious';
    status.textContent = label;
    status.className   = 'ps-rep-status rep-malicious';
  } else if (rep.reputationRisk > 0) {
    status.textContent = `${rep.reputationRisk}% risk`;
    status.className   = 'ps-rep-status rep-malicious';
  } else {
    status.textContent = 'Clean';
    status.className   = 'ps-rep-status rep-clean';
  }
}

// ── History tab ──────────────────────────────────────────────────────────
async function loadHistory() {
  const history   = await sendMessage({ type: 'GET_HISTORY' });
  const container = $('history-list');

  if (!history?.length) {
    container.innerHTML = '<p class="ps-empty">No scan history yet.</p>';
    return;
  }

  container.innerHTML = history.slice(0, 50).map(entry => {
    const color = LEVEL_COLORS[entry.level] || '#8892a4';
    return `
      <div class="ps-history-item">
        <div class="ps-hist-dot" style="background:${color}"></div>
        <span class="ps-hist-host" title="${entry.url}">${entry.hostname || entry.url}</span>
        <span class="ps-hist-score" style="color:${color}">${entry.score}</span>
        <span class="ps-hist-time">${formatTime(entry.timestamp)}</span>
      </div>
    `;
  }).join('');

  $('btn-clear-history').onclick = async () => {
    await sendMessage({ type: 'CLEAR_HISTORY' });
    container.innerHTML = '<p class="ps-empty">History cleared.</p>';
  };
}

// ── Lists tab ────────────────────────────────────────────────────────────
async function loadLists() {
  const lists = await sendMessage({ type: 'GET_LISTS' });
  renderListItems('blocklist-items', lists?.blocklist || [], 'blocklist');
  renderListItems('safelist-items',  lists?.safelist  || [], 'safelist');
  $('btn-add-block').onclick = () => promptAddDomain('blocklist');
  $('btn-add-safe').onclick  = () => promptAddDomain('safelist');
}

function renderListItems(containerId, items, listType) {
  const container = $(containerId);
  if (!items.length) {
    container.innerHTML = `<p class="ps-empty">No ${listType === 'blocklist' ? 'blocked' : 'trusted'} domains.</p>`;
    return;
  }
  container.innerHTML = items.map(domain => `
    <div class="ps-list-item">
      <span>${domain}</span>
      <button class="ps-list-remove" data-domain="${domain}" data-list="${listType}">✕</button>
    </div>
  `).join('');

  container.querySelectorAll('.ps-list-remove').forEach(btn => {
    btn.onclick = async () => {
      const key     = btn.dataset.list;
      const data    = await browser.storage.local.get(key);
      const updated = (data[key] || []).filter(d => normalizeDomain(d) !== normalizeDomain(btn.dataset.domain));
      await browser.storage.local.set({ [key]: updated });
      loadLists();
    };
  });
}

function promptAddDomain(listType) {
  const domain = prompt(`Add domain to ${listType}:`);
  const normalizedDomain = normalizeDomain(domain);
  if (!normalizedDomain) return;
  browser.storage.local.get(listType).then(result => {
    const updated = [...new Set([...(result[listType] || []).map(normalizeDomain), normalizedDomain].filter(Boolean))];
    browser.storage.local.set({ [listType]: updated }).then(loadLists);
  });
}

// ── Settings tab ─────────────────────────────────────────────────────────
function loadSettings() {
  browser.storage.sync.get([
    'notificationsEnabled','hoverEnabled','formsEnabled',
    'virusTotalKey','urlhausKey'
  ]).then(settings => {
    $('toggle-notifications').checked = settings.notificationsEnabled !== false;
    $('toggle-hover').checked          = settings.hoverEnabled          !== false;
    $('toggle-forms').checked          = settings.formsEnabled          !== false;
    $('vt-key').value = settings.virusTotalKey || '';
    $('uh-key').value = settings.urlhausKey    || '';
  });

  ['notifications','hover','forms'].forEach(key => {
    $(`toggle-${key}`).addEventListener('change', e => {
      browser.storage.sync.set({ [`${key}Enabled`]: e.target.checked });
    });
  });

  $('btn-save-keys').onclick = () => {
    browser.storage.sync.set({
      virusTotalKey: $('vt-key').value.trim(),
      urlhausKey:    $('uh-key').value.trim(),
    }).then(() => showToast('API keys saved'));
  };
}

// ── Utilities ─────────────────────────────────────────────────────────────
function showState(name) {
  ['loading','result','safe','blocklisted','error'].forEach(s => {
    $(`state-${s}`)?.classList.toggle('hidden', s !== name);
  });
}

function formatTime(ts) {
  const diff = Date.now() - ts;
  if (diff < 60000)    return 'just now';
  if (diff < 3600000)  return `${Math.floor(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
  return new Date(ts).toLocaleDateString();
}

function showToast(msg) {
  const t = document.createElement('div');
  t.style.cssText = `position:fixed;bottom:12px;left:50%;transform:translateX(-50%);
    background:#3d7fff;color:#fff;padding:6px 14px;border-radius:20px;
    font-size:11px;font-weight:600;z-index:999;animation:ps-slide-in 0.2s ease`;
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 1800);
}

// ── Boot ──────────────────────────────────────────────────────────────────
init();
