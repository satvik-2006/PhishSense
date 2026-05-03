/**
 * PhishSense — Content Script v2 (Chrome + Firefox)
 *
 * Uses window.psAPI polyfill (loaded before this script).
 * Falls back gracefully if polyfill isn't available.
 */

(function () {
  'use strict';

  // Use psAPI polyfill if available, else raw chrome/browser
  const api = (typeof window !== 'undefined' && window.psAPI)
    ? window.psAPI
    : (typeof browser !== 'undefined' ? browser : chrome);

  function sendMsg(msg) {
    if (window.psAPI) return window.psAPI.sendMessage(msg);
    return new Promise(resolve => {
      try {
        (typeof browser !== 'undefined' ? browser : chrome)
          .runtime.sendMessage(msg, r => resolve(r));
      } catch { resolve(null); }
    });
  }

  // ── State ──────────────────────────────────────────────────────────────
  let pageBlocked = false;
  let tooltip = null;
  let tooltipTimeout = null;
  let tooltipAutoHideTimeout = null;
  const formWarningsShown = new Set();
  const hoverCache = new Map();

  enforceBlockedPage();

  async function enforceBlockedPage() {
    if (!/^https?:\/\//i.test(window.location.href)) return;
    const response = await sendMsg({ type: 'CHECK_BLOCKED_URL', url: window.location.href });
    if (!response?.blocked) return;

    pageBlocked = true;
    const blockedHost = response.hostname || window.location.hostname;
    const blockedUrl = window.location.href;

    try { window.stop(); } catch {}
    renderInlineBlocker(blockedHost, blockedUrl);
    await sendMsg({ type: 'BLOCK_CURRENT_PAGE', url: blockedUrl });
  }

  function renderInlineBlocker(hostname, blockedUrl) {
    const hostText = escapeHTML(hostname);
    const urlText = escapeHTML(blockedUrl);
    const html = `<!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Blocked by PhishSense</title>
        <style>
          * { box-sizing: border-box; }
          body {
            min-height: 100vh;
            margin: 0;
            display: grid;
            place-items: center;
            padding: 28px;
            background: linear-gradient(135deg, #080b12, #101827 54%, #180d14);
            color: #edf3ff;
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          }
          .ps-block-page {
            width: min(760px, 100%);
            display: grid;
            gap: 22px;
            padding: clamp(24px, 5vw, 44px);
            border: 1px solid rgba(126, 149, 190, 0.24);
            border-radius: 8px;
            background: rgba(16, 21, 33, 0.9);
            box-shadow: 0 28px 70px rgba(0, 0, 0, 0.42);
            text-align: center;
          }
          .ps-block-mark {
            width: 118px;
            height: 118px;
            margin: 0 auto;
            display: grid;
            place-items: center;
            border-radius: 50%;
            background: radial-gradient(circle, rgba(255, 77, 93, 0.2), rgba(61, 127, 255, 0.12));
            border: 1px solid rgba(255, 77, 93, 0.28);
          }
          .ps-block-mark svg { width: 78px; height: 78px; }
          h1 {
            margin: 0;
            font-size: clamp(2rem, 7vw, 4rem);
            line-height: 1;
            letter-spacing: 0;
          }
          p { margin: 0; color: #9aa8c7; line-height: 1.6; }
          code {
            display: block;
            max-width: 100%;
            padding: 12px 14px;
            border-radius: 8px;
            background: rgba(8, 11, 18, 0.5);
            color: #edf3ff;
            font-family: "SFMono-Regular", Consolas, monospace;
            white-space: normal;
            overflow-wrap: anywhere;
          }
          .host { color: #ff9aa4; font-weight: 800; }
        </style>
      </head>
      <body>
        <main class="ps-block-page">
          <div class="ps-block-mark" aria-hidden="true">
            <svg viewBox="0 0 64 64" fill="none">
              <path d="M32 4l22 9v15c0 15.5-8.9 25.9-22 32C18.9 53.9 10 43.5 10 28V13l22-9z" fill="#3d7fff"/>
              <path d="M20 44L44 20" stroke="#ff4d5d" stroke-width="7" stroke-linecap="round"/>
              <path d="M22 31h20v15H22V31z" fill="#edf3ff"/>
              <path d="M26 31v-6a6 6 0 0 1 12 0v6" stroke="#edf3ff" stroke-width="5" stroke-linecap="round"/>
            </svg>
          </div>
          <h1>Blocked by PhishSense</h1>
          <p><span class="host">${hostText}</span> is on your blocklist, so this website was stopped before further use.</p>
          <code>${urlText}</code>
        </main>
      </body>
      </html>`;

    try {
      document.open();
      document.write(html);
      document.close();
    } catch {
      document.documentElement.innerHTML = html;
    }
  }

  function escapeHTML(value) {
    return String(value || '').replace(/[&<>"']/g, char => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[char]));
  }

  // ── Settings ───────────────────────────────────────────────────────────
  let hoverEnabled = true;
  let formsEnabled = true;
  (typeof browser !== 'undefined' ? browser : chrome)
    .storage.sync.get(['hoverEnabled', 'formsEnabled'], s => {
      hoverEnabled = s.hoverEnabled !== false;
      formsEnabled = s.formsEnabled !== false;
    });

  // ── Init ───────────────────────────────────────────────────────────────
  function init() {
    if (pageBlocked) return;
    createTooltip();
    if (hoverEnabled) setupLinkHovers();
    if (formsEnabled) requestAnimationFrame(scanFormsAndInject);
  }

  // ── Tooltip ────────────────────────────────────────────────────────────
  function createTooltip() {
    tooltip = document.createElement('div');
    tooltip.id = 'phishsense-tooltip';
    tooltip.innerHTML = '<div class="ps-tooltip-inner"><div class="ps-loader">Checking...</div></div>';
    document.documentElement.appendChild(tooltip);
  }

  function showTooltip(x, y, content, autoHide = true) {
    if (!tooltip) return;
    clearTimeout(tooltipAutoHideTimeout);
    tooltip.querySelector('.ps-tooltip-inner').innerHTML = content;
    tooltip.style.left = `${Math.min(x + 12, window.innerWidth - 290)}px`;
    tooltip.style.top  = `${Math.min(y + 12, window.innerHeight - 120)}px`;
    tooltip.classList.add('ps-visible');
    if (autoHide) {
      tooltipAutoHideTimeout = setTimeout(hideTooltip, 2500);
    }
  }

  function hideTooltip() {
    clearTimeout(tooltipAutoHideTimeout);
    tooltip?.classList.remove('ps-visible');
  }

  // ── Link hover previews ────────────────────────────────────────────────
  function setupLinkHovers() {
    document.addEventListener('mouseover', async (e) => {
      const link = e.target.closest('a[href]');
      if (!link) return;
      const href = link.href;
      if (!href || href.startsWith('javascript:') || href.startsWith('#')) return;

      clearTimeout(tooltipTimeout);
      tooltipTimeout = setTimeout(async () => {
        const checkStartTime = Date.now();
        showTooltip(e.clientX, e.clientY,
          `<div class="ps-checking"><span class="ps-spin">⊙</span> Checking link...</div>`
        , false);
        let result = hoverCache.get(href);
        if (!result) {
          result = await sendMsg({ type: 'ANALYZE_URL', url: href });
          if (result) hoverCache.set(href, result);
        }
        
        // Ensure at least 1 second of "Checking..." is shown
        const elapsedTime = Date.now() - checkStartTime;
        const remainingBuffer = Math.max(0, 1000 - elapsedTime);
        
        if (result) {
          const show = () => showTooltip(e.clientX, e.clientY, buildTooltipHTML(href, result));
          if (remainingBuffer > 0) {
            setTimeout(show, remainingBuffer);
          } else {
            show();
          }
        }
      }, 400);
    });

    document.addEventListener('mouseout', e => {
      if (e.target.closest('a[href]')) {
        clearTimeout(tooltipTimeout);
        setTimeout(hideTooltip, 200);
      }
    });

    document.addEventListener('mousemove', e => {
      if (tooltip?.classList.contains('ps-visible')) {
        tooltip.style.left = `${Math.min(e.clientX + 12, window.innerWidth - 290)}px`;
        tooltip.style.top  = `${Math.min(e.clientY + 12, window.innerHeight - 120)}px`;
      }
    });
  }

  function deriveLevel(score, level) {
    if (level) return level;
    if (typeof score !== 'number') return 'caution';
    if (score >= 70) return 'dangerous';
    if (score >= 45) return 'suspicious';
    if (score >= 20) return 'caution';
    return 'safe';
  }

  function buildTooltipHTML(url, result) {
    const levelColors = {
      safe:       { bg:'#1a2e1a', accent:'#4caf50', label:'Safe',       bodyBg:'',        textColor:'' },
      caution:    { bg:'#2e2a10', accent:'#ffc107', label:'Caution',    bodyBg:'',        textColor:'' },
      suspicious: { bg:'#2e1e0a', accent:'#ff9800', label:'Suspicious', bodyBg:'',        textColor:'' },
      dangerous:  { bg:'#b71c1c', accent:'#ffffff', label:'⚠ DANGER',  bodyBg:'#c62828', textColor:'#ffcdd2' },
    };
    const level = deriveLevel(result.score, result.level);
    const { bg, accent, label, bodyBg, textColor } = levelColors[level] || levelColors.caution;
    const score = typeof result.score === 'number' && isFinite(result.score) ? Math.round(result.score) : 0;
    const isDangerous = level === 'dangerous';
    let hostname = '';
    try { hostname = new URL(url).hostname; } catch {}

    const topSignals = (result.signals || [])
      .filter(s => s.points > 0)
      .sort((a, b) => b.points - a.points)
      .slice(0, 2);

    const borderStyle = isDangerous ? '4px solid #ff1744' : `3px solid ${accent}`;
    const scoreDisplay = isDangerous
      ? `<span style="font-size:20px">🚨</span>`
      : `${score}<small>/100</small>`;
    const subLine = isDangerous
      ? `<span style="color:#ffcdd2;font-size:10px;margin-top:3px;display:block">Score: ${score}/100 — Malicious URL detected</span>`
      : '';

    return `
      <div class="ps-tt-header" style="background:${bg}; border-left:${borderStyle}">
        <div class="ps-tt-score" style="color:${accent}; font-weight:700">${scoreDisplay}</div>
        <div class="ps-tt-meta">
          <span class="ps-tt-level" style="color:${accent}; font-weight:700">${label}</span>
          <span class="ps-tt-host" style="${textColor ? 'color:'+textColor : ''}">${hostname}</span>
          ${subLine}
        </div>
      </div>
      <div style="${bodyBg ? 'background:'+bodyBg+';' : ''}padding:0">
      ${topSignals.length > 0
        ? `<div class="ps-tt-signals">${topSignals.map(s =>
            `<div class="ps-tt-signal" style="${textColor ? 'color:'+textColor+';font-weight:600' : ''}">⚡ ${s.signal}</div>`).join('')}</div>`
        : `<div class="ps-tt-verdict" style="${textColor ? 'color:'+textColor+';font-weight:600' : ''}">${result.verdict || 'No major threats detected.'}</div>`
      }
      </div>
    `;
  }

  // ── Form scanning & inline warnings ───────────────────────────────────
  function scanFormsAndInject() {
    document.querySelectorAll('form').forEach((form, idx) => {
      if (formWarningsShown.has(idx)) return;
      const hasPassword = form.querySelector('input[type="password"]');
      const hasEmail    = form.querySelector('input[type="email"], input[name*="email" i], input[placeholder*="email" i]');
      if (!hasPassword && !hasEmail) return;

      let isCrossDomain = false;
      try {
        const actionHost = new URL(form.action).hostname;
        isCrossDomain = actionHost && actionHost !== window.location.hostname;
      } catch {}

      if (isCrossDomain) {
        let actionHost = '';
        try { actionHost = new URL(form.action).hostname; } catch {}
        injectFormWarning(form, 'danger',
          `⚠️ PhishSense: This form submits your data to an external site: <strong>${actionHost}</strong>`
        );
      } else if (hasPassword) {
        injectFormWarning(form, 'info',
          '🔒 PhishSense: Password field detected. Ensure you trust this site.'
        );
      }
      formWarningsShown.add(idx);
    });
  }

  function injectFormWarning(form, type, message) {
    const warning = document.createElement('div');
    warning.className = `phishsense-form-warning ps-fw-${type}`;
    warning.innerHTML = `
      <span class="ps-fw-icon">${type === 'danger' ? '🚨' : '🔐'}</span>
      <span class="ps-fw-text">${message}</span>
      <button class="ps-fw-close" onclick="this.parentElement.remove()">✕</button>
    `;
    form.insertAdjacentElement('beforebegin', warning);
  }

  // ── DOM scan (called from background) ─────────────────────────────────
  function performDOMScan() {
    const forms = [];
    document.querySelectorAll('form').forEach((form, idx) => {
      const inputs           = form.querySelectorAll('input');
      const hasPasswordField = [...inputs].some(i => i.type === 'password');
      const hasEmailField    = [...inputs].some(i =>
        i.type === 'email' ||
        i.name?.toLowerCase().includes('email') ||
        i.placeholder?.toLowerCase().includes('email')
      );
      if (!hasPasswordField && !hasEmailField) return;

      let crossDomainSubmit = false, actionDomain = '';
      try {
        actionDomain = new URL(form.action).hostname;
        crossDomainSubmit = actionDomain !== window.location.hostname;
      } catch {}

      forms.push({
        index: idx, hasPasswordField, hasEmailField,
        crossDomainSubmit, actionDomain,
        riskScore: (hasPasswordField ? 20 : 0) + (crossDomainSubmit ? 40 : 0),
      });
    });

    const bodyText    = document.body?.innerText?.toLowerCase() || '';
    const urgencyList = [
      'act now','immediately','urgent','your account has been','suspended',
      'verify your identity','confirm your details','unusual activity',
      'security alert','action required','your account will be closed',
      'must verify','24 hours','failure to','account will be closed',
    ].filter(p => bodyText.includes(p));

    const title  = document.title.toLowerCase();
    const brands = ['paypal','amazon','apple','microsoft','google','facebook',
      'netflix','ebay','chase','wellsfargo','citibank','coinbase']
      .filter(b => title.includes(b));

    // Meta-refresh cross-domain
    const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');
    let metaRefreshRisk = 0;
    if (metaRefresh) {
      try {
        const target = (metaRefresh.content.match(/url=(.+)/i) || [])[1];
        if (target && new URL(target).hostname !== window.location.hostname)
          metaRefreshRisk = 20;
      } catch {}
    }

    // Script obfuscation
    const scripts = [...document.querySelectorAll('script')].map(s => s.textContent).join('\n');
    const obfuscated = [/\beval\s*\(/, /\bunescape\s*\(/, /String\.fromCharCode/, /\batob\s*\(/]
      .filter(re => re.test(scripts)).length >= 2;

    const formRisk        = forms.reduce((max, f) => Math.max(max, f.riskScore), 0);
    const urgencyRisk     = Math.min(urgencyList.length * 7, 28);
    const brandRisk       = brands.length > 0 ? 25 : 0;
    const obfuscationRisk = obfuscated ? 18 : 0;
    const totalDomRisk    = Math.min(formRisk + urgencyRisk + brandRisk + metaRefreshRisk + obfuscationRisk, 100);

    const summary = [];
    if (forms.some(f => f.crossDomainSubmit))
      summary.push('Form submits credentials to external domain');
    if (forms.some(f => f.hasPasswordField))
      summary.push('Password input detected on this page');
    if (urgencyList.length > 0)
      summary.push(`Urgency language: "${urgencyList[0]}"`);
    if (brands.length > 0)
      summary.push(`Brand impersonation: ${brands.join(', ')}`);
    if (metaRefreshRisk > 0)
      summary.push('Meta-refresh redirects to external domain');
    if (obfuscated)
      summary.push('Script obfuscation detected');

    return { forms, urgencyPhrases: urgencyList, brands, totalDomRisk, summary, hasCredentialForms: forms.length > 0 };
  }

  function showPageBanner(level, verdict) {
    if (document.getElementById('phishsense-banner')) return;
    const banner = document.createElement('div');
    banner.id = 'phishsense-banner';
    banner.className = `ps-banner ps-banner-${level}`;
    banner.innerHTML = `
      <div class="ps-banner-content">
        <span class="ps-banner-icon">${level === 'dangerous' ? '🚨' : '⚠️'}</span>
        <span class="ps-banner-text"><strong>PhishSense:</strong> ${verdict}</span>
        <button class="ps-banner-close" onclick="this.closest('#phishsense-banner').remove()">Dismiss</button>
      </div>
    `;
    document.body.insertAdjacentElement('afterbegin', banner);
  }

  // ── Message listener ───────────────────────────────────────────────────
  (typeof browser !== 'undefined' ? browser : chrome).runtime.onMessage.addListener(
    (message, sender, sendResponse) => {
      if (message.type === 'SCAN_DOM') {
        try {
          sendResponse(performDOMScan());
        } catch (err) {
          sendResponse({ error: err.message, totalDomRisk: 0, summary: [] });
        }
        return true;
      }
      if (message.type === 'SHOW_PAGE_WARNING') {
        showPageBanner(message.level, message.verdict);
      }
    }
  );

  // ── Boot ───────────────────────────────────────────────────────────────
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
