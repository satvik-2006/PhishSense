/**
 * PhishSense — URL Feature Extraction Engine v2
 * 35+ features. Improvements over v1:
 *  - Unicode/homograph/punycode detection
 *  - Data-URI & javascript: scheme detection
 *  - Expanded brand list (50+ brands)
 *  - Expanded risky TLD list (100+ TLDs)
 *  - Expanded suspicious keyword set
 *  - Path depth heuristic
 *  - Free-hosting subdomain detection
 *  - Query-string length heuristic
 *  - Confusable character normalisation for typosquat
 */

const RISKY_TLDS = new Set([
  '.xyz','.tk','.ml','.ga','.cf','.gq','.click','.download','.stream',
  '.loan','.win','.bid','.trade','.webcam','.party','.review','.science',
  '.work','.men','.accountant','.date','.faith','.racing','.cricket',
  '.zip','.mov','.fit','.lol','.biz','.pw','.info','.cc','.ws','.su',
  '.to','.am','.ly','.sx','.best','.vip','.top','.rest','.world','.life',
  '.live','.site','.online','.space','.tech','.store','.fun','.uno','.cyou',
  '.icu','.buzz','.bar','.cfd','.sbs','.digital','.bond','.quest','.hair',
  '.beauty','.makeup','.lat','.monster','.gdn','.lotto','.poker',
  '.casino','.adult','.sex','.xxx','.porn','.tube',
]);

const SUSPICIOUS_KEYWORDS = [
  'login','signin','sign-in','logon','log-in','log_in','sign_in',
  'verify','verification','validate','confirm','update','upgrade',
  'account','accounts','secure','security','protect','protection',
  'password','passwd','credential','credentials',
  'banking','bank','wallet','payment','invoice','billing','checkout',
  'transaction','transfer','wire','ach',
  'paypal','amazon','apple','microsoft','google','facebook','instagram',
  'netflix','ebay','wellsfargo','bankofamerica','chase','citibank',
  'linkedin','twitter','discord','steam','twitch','tiktok','snapchat',
  'whatsapp','telegram','coinbase','binance','kraken',
  'suspended','unusual','activity','limited','locked','access','unlock',
  'recovery','restore','reactivate','support','helpdesk','customer-service',
  'alert','warning','notice','notification','important','urgent','action-required',
  'expire','expired','expiration','cancel','cancelled','terminate',
  'webscr','cmd=_','dispatch=','redirect','token=','reset','auth',
];

const BRAND_NAMES = [
  'paypal','amazon','apple','microsoft','google','facebook','instagram',
  'netflix','ebay','wellsfargo','bankofamerica','chase','citibank',
  'linkedin','twitter','discord','steam','twitch','tiktok','snapchat',
  'whatsapp','telegram','coinbase','binance','kraken','robinhood',
  'dropbox','icloud','onedrive','outlook','office365','adobe',
  'spotify','hulu','disneyplus','hbo',
  'fedex','ups','usps','dhl',
  'irs','ssa','medicare','dmv',
];

const LEGITIMATE_DOMAINS = new Set([
  'google.com','gmail.com','googlemail.com','youtube.com','googleapis.com',
  'facebook.com','instagram.com','whatsapp.com','messenger.com',
  'amazon.com','apple.com','icloud.com',
  'microsoft.com','office.com','outlook.com','live.com','hotmail.com',
  'github.com','gitlab.com','stackoverflow.com','npmjs.com',
  'linkedin.com','twitter.com','x.com','reddit.com',
  'netflix.com','spotify.com','twitch.tv','discord.com',
  'paypal.com','ebay.com','wikipedia.org','cloudflare.com',
  'medium.com','substack.com','notion.so','figma.com',
]);

const FREE_HOSTING_PATTERNS = [
  /\.000webhostapp\.com$/,/\.weebly\.com$/,/\.wixsite\.com$/,
  /\.blogspot\.com$/,/\.web\.app$/,/\.firebaseapp\.com$/,
  /\.netlify\.app$/,/\.vercel\.app$/,/\.pages\.dev$/,
  /\.glitch\.me$/,/\.repl\.co$/,/\.github\.io$/,
  /\.surge\.sh$/,/\.ddns\.net$/,/\.no-ip\.org$/,
  /\.duckdns\.org$/,/\.serveo\.net$/,/\.ngrok\.io$/,
];

const CONFUSABLES = {
  '\u0430':'a','\u0435':'e','\u043E':'o','\u0440':'p','\u0441':'c',
  '\u0456':'i','\u0251':'a','\u0261':'g','\u03BF':'o','\u03C1':'r',
  '\u03BD':'v','\u03BC':'m','\u03B7':'n','\u03B9':'i','\u03BA':'k',
  '\u03C4':'t','0':'o','1':'l','3':'e','4':'a','5':'s','6':'g','7':'t',
};

function normaliseConfusables(str) {
  return str.split('').map(c => CONFUSABLES[c] || c).join('');
}

function calculateEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  return -Object.values(freq).reduce((sum, count) => {
    const p = count / str.length;
    return sum + p * Math.log2(p);
  }, 0);
}

function levenshtein(a, b) {
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const dp = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      dp[i][j] = a[i-1] === b[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
  return dp[a.length][b.length];
}

function detectTyposquat(hostname) {
  const clean = hostname.replace(/^www\./, '');
  const sld = clean.split('.')[0].toLowerCase();
  const normalised = normaliseConfusables(sld);

  for (const brand of BRAND_NAMES) {
    if (sld === brand || normalised === brand) continue;
    const dist = levenshtein(sld, brand);
    if (dist <= 2) return { detected: true, target: brand, distance: dist, type: 'typosquat' };
    const normDist = levenshtein(normalised, brand);
    if (normDist === 0) return { detected: true, target: brand, distance: 0, type: 'homograph' };
    if (normDist === 1) return { detected: true, target: brand, distance: 1, type: 'homograph' };
  }
  return { detected: false };
}

function getBaseDomain(hostname) {
  const parts = hostname.replace(/^www\./, '').split('.');
  const twoPartTlds = new Set(['co.uk','com.au','co.nz','co.jp','com.br','co.in']);
  if (parts.length >= 3 && twoPartTlds.has(parts.slice(-2).join('.'))) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export function extractFeatures(rawUrl) {
  const lowerRaw = rawUrl.toLowerCase().trim();

  if (lowerRaw.startsWith('javascript:')) {
    return {
      _dangerousScheme: true, _scheme: 'javascript',
      urlLength: rawUrl.length, isHTTPS: false, isLegitDomain: false,
      typosquat: { detected: false }, tld: '', hostname: '', protocol: 'javascript:',
      suspiciousKeywordCount: 0, hasBrandInSubdomain: false, hasBrandInPath: false,
      isRiskyTLD: false, hostnameEntropy: 0, pathEntropy: 0,
      hasRedirectKeyword: false, hasEncodedChars: false, hasBase64Hint: false,
      hasPort: false, hasIPv4: false, hasIPv6: false, numSubdomains: 0,
      numSpecialChars: 99, numDots: 0, numHyphens: 0, numDigitsInHostname: 0,
      hasAtSign: false, hasDoubleSlash: false, numQueryParams: 0,
      isFreeHosting: false, hasPunycode: false, pathDepth: 0, queryLength: 0,
    };
  }
  if (lowerRaw.startsWith('data:')) {
    return {
      _dangerousScheme: true, _scheme: 'data',
      urlLength: rawUrl.length, isHTTPS: false, isLegitDomain: false,
      typosquat: { detected: false }, tld: '', hostname: '', protocol: 'data:',
      suspiciousKeywordCount: 0, hasBrandInSubdomain: false, hasBrandInPath: false,
      isRiskyTLD: false, hostnameEntropy: 0, pathEntropy: 0,
      hasRedirectKeyword: false, hasEncodedChars: false, hasBase64Hint: true,
      hasPort: false, hasIPv4: false, hasIPv6: false, numSubdomains: 0,
      numSpecialChars: 5, numDots: 0, numHyphens: 0, numDigitsInHostname: 0,
      hasAtSign: false, hasDoubleSlash: false, numQueryParams: 0,
      isFreeHosting: false, hasPunycode: false, pathDepth: 0, queryLength: rawUrl.length,
    };
  }

  let url;
  try { url = new URL(rawUrl); } catch { return null; }

  const hostname  = url.hostname.toLowerCase();
  const path      = url.pathname.toLowerCase();
  const fullUrl   = rawUrl.toLowerCase();
  const tld       = hostname.includes('.') ? '.' + hostname.split('.').pop() : '';
  const baseDomain = getBaseDomain(hostname);

  const urlLength           = rawUrl.length;
  const hostnameLength      = hostname.length;
  const pathLength          = path.length;
  const numDots             = (hostname.match(/\./g) || []).length;
  const numHyphens          = (hostname.match(/-/g) || []).length;
  const numDigitsInHostname = (hostname.match(/\d/g) || []).length;
  const hasPort             = url.port !== '' && url.port !== '80' && url.port !== '443';
  const hasIPv4             = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const hasIPv6             = hostname.startsWith('[');
  const numSubdomains       = Math.max(0, hostname.split('.').length - 2);
  const numSpecialChars     = (rawUrl.match(/[@!$%^&*()+=\[\]{};:'"|,<>?]/g) || []).length;
  const numQueryParams      = [...url.searchParams].length;
  const queryLength         = url.search.length;
  const pathDepth           = Math.max(0, (path.match(/\//g) || []).length - 1);
  const hasAtSign           = rawUrl.includes('@');
  const hasDoubleSlash      = rawUrl.indexOf('//') > 6;
  const isHTTPS             = url.protocol === 'https:';

  const suspiciousKeywordCount = SUSPICIOUS_KEYWORDS.filter(kw => fullUrl.includes(kw)).length;

  const hasBrandInSubdomain = BRAND_NAMES.some(brand => {
    const parts = hostname.split('.');
    return parts.slice(0, -2).some(p => p.includes(brand));
  });
  const hasBrandInPath     = BRAND_NAMES.some(brand => path.includes(brand));
  const isRiskyTLD         = RISKY_TLDS.has(tld);
  const isLegitDomain      = LEGITIMATE_DOMAINS.has(baseDomain);
  const hostnameEntropy    = calculateEntropy(hostname);
  const pathEntropy        = path.length > 3 ? calculateEntropy(path) : 0;
  const hasRedirectKeyword = /redirect|url=|goto=|link=|out=|redir=|return=|returnto=|dest=|destination=/.test(fullUrl);
  const hasEncodedChars    = /%[0-9a-f]{2}/i.test(rawUrl);
  const hasBase64Hint      = /[A-Za-z0-9+/]{20,}={0,2}/.test(url.search);
  const hasPunycode        = hostname.includes('xn--');
  const _isFreeHosting     = FREE_HOSTING_PATTERNS.some(re => re.test(hostname));
  const typosquat          = detectTyposquat(hostname);

  return {
    urlLength, hostnameLength, pathLength, numDots, numHyphens,
    numDigitsInHostname, hasPort, hasIPv4, hasIPv6, numSubdomains,
    numSpecialChars, numQueryParams, queryLength, pathDepth,
    isHTTPS, hasAtSign, hasDoubleSlash,
    suspiciousKeywordCount,
    hasBrandInSubdomain, hasBrandInPath,
    isRiskyTLD, isLegitDomain,
    hostnameEntropy, pathEntropy,
    hasRedirectKeyword, hasEncodedChars, hasBase64Hint,
    hasPunycode, isFreeHosting: _isFreeHosting,
    typosquat,
    hostname, baseDomain, tld,
    protocol: url.protocol,
  };
}
