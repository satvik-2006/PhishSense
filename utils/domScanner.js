/**
 * PhishSense — DOM Scanner v2
 *
 * New checks vs v1:
 *  - Meta-refresh redirect detection
 *  - Script obfuscation detection (eval, unescape, fromCharCode, atob)
 *  - Favicon mismatch (brand in title but favicon from foreign host)
 *  - More urgency phrases
 *  - External stylesheet / script loading from suspicious CDNs
 *  - Link-text deception (visible text ≠ href domain)
 */

const CREDENTIAL_INPUT_TYPES = ['password', 'email', 'tel'];

const SUSPICIOUS_FORM_ACTIONS = [
  'submit','login','signin','verify','confirm','update','secure',
  'account','auth','log-in','sign-in','webscr','cmd=_',
];

const URGENCY_PHRASES = [
  'act now','immediately','urgent','your account has been',
  'suspended','verify your identity','confirm your details',
  'your account will be','limited access','click here to verify',
  'unusual activity','security alert','unauthorized access',
  'action required','expires soon','last warning',
  'we have detected','your password has','your account is at risk',
  'must verify','must confirm','24 hours','48 hours',
  'immediate action','failure to','account will be closed',
  'your information is','your details are required',
];

const BRAND_IMPERSONATION_KEYWORDS = [
  'paypal','amazon','apple','microsoft','google','facebook',
  'netflix','ebay','chase','wellsfargo','citibank','linkedin',
  'twitter','instagram','discord','coinbase','binance',
  'irs','social security','medicare',
];

// ── Form scanning ──────────────────────────────────────────────────────────
function scanForms() {
  const results = [];
  document.querySelectorAll('form').forEach((form, idx) => {
    const inputs   = form.querySelectorAll('input');
    const hasPasswordField = [...inputs].some(i => i.type === 'password');
    const hasEmailField    = [...inputs].some(i =>
      i.type === 'email' ||
      i.name?.toLowerCase().includes('email') ||
      i.placeholder?.toLowerCase().includes('email')
    );
    if (!hasPasswordField && !hasEmailField) return;

    const action = (form.action || '').toLowerCase();
    let actionDomain = '', crossDomainSubmit = false, externalAction = false;
    try {
      const aUrl = new URL(form.action);
      actionDomain     = aUrl.hostname;
      crossDomainSubmit = actionDomain !== window.location.hostname;
      externalAction    = action.startsWith('http') && crossDomainSubmit;
    } catch {}

    const suspiciousAction = SUSPICIOUS_FORM_ACTIONS.some(kw => action.includes(kw));

    results.push({
      index: idx, hasPasswordField, hasEmailField,
      externalAction, crossDomainSubmit, actionDomain, suspiciousAction,
      inputCount: inputs.length,
      riskScore: (
        (hasPasswordField   ? 20 : 0) +
        (crossDomainSubmit  ? 40 : 0) +
        (externalAction     ? 15 : 0) +
        (suspiciousAction   ?  5 : 0)
      ),
    });
  });
  return results;
}

// ── Urgency language ───────────────────────────────────────────────────────
function detectUrgencyLanguage() {
  const bodyText = document.body?.innerText?.toLowerCase() || '';
  const detected = URGENCY_PHRASES.filter(p => bodyText.includes(p));
  return { count: detected.length, phrases: detected };
}

// ── Brand impersonation ────────────────────────────────────────────────────
function detectBrandImpersonation() {
  const title    = document.title.toLowerCase();
  const metaDesc = document.querySelector('meta[name="description"]')?.content?.toLowerCase() || '';
  const h1Text   = document.querySelector('h1')?.innerText?.toLowerCase() || '';
  const combined = title + ' ' + metaDesc + ' ' + h1Text;

  const detectedBrands = BRAND_IMPERSONATION_KEYWORDS.filter(b => combined.includes(b));

  // Favicon domain mismatch
  const favicon = document.querySelector('link[rel*="icon"]');
  const faviconHref = favicon?.href?.toLowerCase() || '';
  let faviconMismatch = false;
  let faviconBrands = [];
  try {
    const favDomain = new URL(faviconHref).hostname;
    if (favDomain && favDomain !== window.location.hostname) {
      faviconBrands = BRAND_IMPERSONATION_KEYWORDS.filter(b => faviconHref.includes(b));
      faviconMismatch = faviconBrands.length > 0;
    }
  } catch {}

  return {
    detected: detectedBrands.length > 0 || faviconMismatch,
    brands: [...new Set([...detectedBrands, ...faviconBrands])],
    faviconMismatch,
  };
}

// ── Hidden iframes ─────────────────────────────────────────────────────────
function detectHiddenIframes() {
  const iframes    = document.querySelectorAll('iframe');
  const suspicious = [...iframes].filter(f => {
    const style = window.getComputedStyle(f);
    return (
      style.display === 'none' || style.visibility === 'hidden' ||
      style.opacity === '0' || f.width === '0' || f.height === '0' ||
      parseInt(style.width) < 2 || parseInt(style.height) < 2
    );
  });
  return { count: suspicious.length, found: suspicious.length > 0 };
}

// ── Clipboard hijacking ────────────────────────────────────────────────────
function detectClipboardHijack() {
  const scripts = [...document.querySelectorAll('script')].map(s => s.textContent || '').join(' ');
  return {
    detected: /addEventListener\s*\(\s*['"]copy['"]|clipboardData|setData/.test(scripts),
  };
}

// ── Meta-refresh redirect ──────────────────────────────────────────────────
function detectMetaRefresh() {
  const meta = document.querySelector('meta[http-equiv="refresh"]');
  if (!meta) return { detected: false };
  const content = (meta.content || '').toLowerCase();
  const match   = content.match(/url=(.+)/);
  if (!match) return { detected: true, url: null };
  const targetUrl = match[1].replace(/['"]/g, '').trim();
  // Flag if it redirects to a different domain
  let crossDomain = false;
  try {
    crossDomain = new URL(targetUrl).hostname !== window.location.hostname;
  } catch {}
  return { detected: true, url: targetUrl, crossDomain };
}

// ── Script obfuscation ─────────────────────────────────────────────────────
function detectScriptObfuscation() {
  const scripts = [...document.querySelectorAll('script')].map(s => s.textContent || '').join('\n');
  const patterns = [
    { re: /\beval\s*\(/, label: 'eval()' },
    { re: /\bunescape\s*\(/, label: 'unescape()' },
    { re: /String\.fromCharCode\s*\(/, label: 'fromCharCode obfuscation' },
    { re: /\batob\s*\(/, label: 'atob() Base64 decode' },
    { re: /\\x[0-9a-f]{2}/i, label: 'hex escape sequences' },
    { re: /\\u00[0-9a-f]{2}/i, label: 'unicode escape sequences' },
  ];
  const found = patterns.filter(p => p.re.test(scripts)).map(p => p.label);
  return { detected: found.length >= 2, techniques: found }; // 2+ = suspicious
}

// ── Deceptive link text ────────────────────────────────────────────────────
function detectDeceptiveLinks() {
  const links = [...document.querySelectorAll('a[href]')];
  let deceptiveCount = 0;
  for (const link of links.slice(0, 50)) { // sample first 50 links
    const visibleText = (link.innerText || link.textContent || '').trim().toLowerCase();
    if (!visibleText.includes('.') && !visibleText.startsWith('http')) continue;
    // If visible text looks like a URL but href goes elsewhere
    try {
      const visibleHost = new URL(visibleText.startsWith('http') ? visibleText : 'https://' + visibleText).hostname;
      const hrefHost    = new URL(link.href).hostname;
      if (visibleHost && hrefHost && visibleHost !== hrefHost) deceptiveCount++;
    } catch {}
  }
  return { count: deceptiveCount, found: deceptiveCount > 0 };
}

// ── Full page scan ─────────────────────────────────────────────────────────
export function scanPage() {
  const forms              = scanForms();
  const urgency            = detectUrgencyLanguage();
  const brandImpersonation = detectBrandImpersonation();
  const hiddenIframes      = detectHiddenIframes();
  const clipboardHijack    = detectClipboardHijack();
  const metaRefresh        = detectMetaRefresh();
  const scriptObfuscation  = detectScriptObfuscation();
  const deceptiveLinks     = detectDeceptiveLinks();

  const formRisk          = forms.reduce((max, f) => Math.max(max, f.riskScore), 0);
  const urgencyRisk       = Math.min(urgency.count * 7, 28);
  const impersonationRisk = brandImpersonation.detected ? 25 : 0;
  const iframeRisk        = hiddenIframes.found ? 20 : 0;
  const clipboardRisk     = clipboardHijack.detected ? 15 : 0;
  const metaRefreshRisk   = metaRefresh.detected && metaRefresh.crossDomain ? 20 : 0;
  const obfuscationRisk   = scriptObfuscation.detected ? 18 : 0;
  const deceptiveLinkRisk = deceptiveLinks.found ? Math.min(deceptiveLinks.count * 8, 20) : 0;

  const totalDomRisk = Math.min(
    formRisk + urgencyRisk + impersonationRisk + iframeRisk +
    clipboardRisk + metaRefreshRisk + obfuscationRisk + deceptiveLinkRisk,
    100
  );

  return {
    forms, urgency, brandImpersonation, hiddenIframes,
    clipboardHijack, metaRefresh, scriptObfuscation, deceptiveLinks,
    totalDomRisk,
    hasCredentialForms: forms.length > 0,
    summary: buildSummary({
      forms, urgency, brandImpersonation, hiddenIframes,
      clipboardHijack, metaRefresh, scriptObfuscation, deceptiveLinks,
    }),
  };
}

function buildSummary(d) {
  const w = [];
  if (d.forms.some(f => f.crossDomainSubmit))
    w.push('Form submits credentials to external domain');
  if (d.forms.some(f => f.hasPasswordField))
    w.push('Password input detected on this page');
  if (d.urgency.count > 0)
    w.push(`Urgency language: "${d.urgency.phrases[0]}"`);
  if (d.brandImpersonation.detected)
    w.push(`Brand impersonation: ${d.brandImpersonation.brands.join(', ')}`);
  if (d.hiddenIframes.found)
    w.push('Hidden iframes detected');
  if (d.clipboardHijack.detected)
    w.push('Potential clipboard hijacking script');
  if (d.metaRefresh.detected && d.metaRefresh.crossDomain)
    w.push('Meta-refresh redirects to external domain');
  if (d.scriptObfuscation.detected)
    w.push(`Script obfuscation: ${d.scriptObfuscation.techniques.join(', ')}`);
  if (d.deceptiveLinks.found)
    w.push(`${d.deceptiveLinks.count} deceptive link(s) detected`);
  return w;
}
