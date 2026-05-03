/**
 * PhishSense — Heuristic Risk Classifier v2
 *
 * Improvements over v1:
 *  - New signals: punycode, free-hosting, dangerous schemes,
 *    path depth, query length, IPv6
 *  - Higher weight for homograph attacks (distinct from typosquat)
 *  - Weighted trust bonuses adjusted
 *  - Improved verdict messages
 */

import { extractFeatures } from '../utils/urlFeatures.js';

const WEIGHTS = {
  // ── URL structure (max ~45 pts) ──────────────────────────────────────
  urlLength:           { threshold: 75,  score: 8  },
  urlLengthHigh:       { threshold: 120, score: 7  },
  numDots:             { threshold: 4,   score: 6  },
  numHyphens:          { threshold: 2,   score: 5  },
  numDigitsInHostname: { threshold: 3,   score: 5  },
  numSubdomains:       { threshold: 3,   score: 8  },
  hasPort:             { score: 7  },
  hasIPv4:             { score: 18 },   // raised — almost always phishing
  hasIPv6:             { score: 12 },
  hasAtSign:           { score: 14 },   // credential injection
  hasDoubleSlash:      { score: 8  },
  numSpecialChars:     { threshold: 3,   score: 6  },
  pathDepth:           { threshold: 5,   score: 6  },   // new
  queryLength:         { threshold: 200, score: 5  },   // new

  // ── Content signals (max ~55 pts) ────────────────────────────────────
  suspiciousKeywords1: { threshold: 1,   score: 8  },
  suspiciousKeywords2: { threshold: 3,   score: 10 },
  suspiciousKeywords3: { threshold: 6,   score: 8  },   // new: many keywords
  hasBrandInSubdomain: { score: 22 },   // raised — strong impersonation signal
  hasBrandInPath:      { score: 8  },
  isRiskyTLD:          { score: 12 },
  hasRedirectKeyword:  { score: 9  },
  hasEncodedChars:     { score: 5  },
  hasBase64Hint:       { score: 7  },
  hasPunycode:         { score: 20 },   // new — punycode = likely homograph
  isFreeHosting:       { score: 10 },   // new — free host used for phishing
  dangerousScheme:     { score: 35 },   // new — javascript: / data: URI

  // ── Entropy signals (max ~15 pts) ────────────────────────────────────
  hostnameEntropy:     { threshold: 3.8, score: 8  },
  pathEntropy:         { threshold: 4.2, score: 7  },

  // ── Trust signals (negative = reduces score) ─────────────────────────
  isHTTPS:             { score: -8  },   // slight reduction (not a guarantee)
  isLegitDomain:       { score: -30 },   // strong trust — raised magnitude

  // ── Typosquat / homograph ────────────────────────────────────────────
  typosquat:           { score: 25 },
  homograph:           { score: 35 },   // new — homograph = stronger signal
};

export function classifyURL(url, domReport = null) {
  const features = extractFeatures(url);
  if (!features) return { error: 'Invalid URL', score: 0, level: 'unknown' };

  let score = 0;
  const triggeredSignals = [];

  function add(signal, points, category) {
    score += points;
    triggeredSignals.push({ signal, points, category });
  }

  // ── Dangerous scheme (javascript: / data: URI) ────────────────────────
  if (features._dangerousScheme) {
    add(`Dangerous URL scheme: ${features._scheme}:`, WEIGHTS.dangerousScheme.score, 'structure');
  }

  // ── URL structure ─────────────────────────────────────────────────────
  if (features.urlLength > WEIGHTS.urlLength.threshold)
    add('Long URL', WEIGHTS.urlLength.score, 'structure');
  if (features.urlLength > WEIGHTS.urlLengthHigh.threshold)
    add('Very long URL', WEIGHTS.urlLengthHigh.score, 'structure');
  if (features.numDots > WEIGHTS.numDots.threshold)
    add('Many subdomains (dots)', WEIGHTS.numDots.score, 'structure');
  if (features.numHyphens > WEIGHTS.numHyphens.threshold)
    add('Multiple hyphens in hostname', WEIGHTS.numHyphens.score, 'structure');
  if (features.numDigitsInHostname > WEIGHTS.numDigitsInHostname.threshold)
    add('Many digits in hostname', WEIGHTS.numDigitsInHostname.score, 'structure');
  if (features.numSubdomains > WEIGHTS.numSubdomains.threshold)
    add('Excessive subdomains', WEIGHTS.numSubdomains.score, 'structure');
  if (features.hasPort)
    add('Non-standard port in URL', WEIGHTS.hasPort.score, 'structure');
  if (features.hasIPv4)
    add('IP address as hostname', WEIGHTS.hasIPv4.score, 'structure');
  if (features.hasIPv6)
    add('IPv6 address as hostname', WEIGHTS.hasIPv6.score, 'structure');
  if (features.hasAtSign)
    add('@ symbol in URL (credential injection)', WEIGHTS.hasAtSign.score, 'structure');
  if (features.hasDoubleSlash)
    add('Double slash redirect pattern', WEIGHTS.hasDoubleSlash.score, 'structure');
  if (features.numSpecialChars > WEIGHTS.numSpecialChars.threshold)
    add('Special characters in URL', WEIGHTS.numSpecialChars.score, 'structure');
  if (features.pathDepth > WEIGHTS.pathDepth.threshold)
    add('Deeply nested URL path', WEIGHTS.pathDepth.score, 'structure');
  if (features.queryLength > WEIGHTS.queryLength.threshold)
    add('Very long query string', WEIGHTS.queryLength.score, 'structure');

  // ── Content ───────────────────────────────────────────────────────────
  if (features.suspiciousKeywordCount >= 1)
    add('Suspicious keywords in URL', WEIGHTS.suspiciousKeywords1.score, 'content');
  if (features.suspiciousKeywordCount >= 3)
    add('Multiple phishing keywords', WEIGHTS.suspiciousKeywords2.score, 'content');
  if (features.suspiciousKeywordCount >= 6)
    add('High concentration of phishing keywords', WEIGHTS.suspiciousKeywords3.score, 'content');
  if (features.hasBrandInSubdomain)
    add('Brand name in subdomain (impersonation)', WEIGHTS.hasBrandInSubdomain.score, 'content');
  if (features.hasBrandInPath)
    add('Brand name in URL path', WEIGHTS.hasBrandInPath.score, 'content');
  if (features.isRiskyTLD)
    add(`Risky top-level domain (${features.tld})`, WEIGHTS.isRiskyTLD.score, 'content');
  if (features.hasRedirectKeyword)
    add('Redirect pattern detected', WEIGHTS.hasRedirectKeyword.score, 'content');
  if (features.hasEncodedChars)
    add('URL-encoded characters', WEIGHTS.hasEncodedChars.score, 'content');
  if (features.hasBase64Hint)
    add('Possible Base64 obfuscation', WEIGHTS.hasBase64Hint.score, 'content');
  if (features.hasPunycode)
    add('Punycode hostname (possible homograph attack)', WEIGHTS.hasPunycode.score, 'content');
  if (features.isFreeHosting)
    add('Free/dynamic hosting service (often abused)', WEIGHTS.isFreeHosting.score, 'content');

  // ── Entropy ───────────────────────────────────────────────────────────
  if (features.hostnameEntropy > WEIGHTS.hostnameEntropy.threshold)
    add('High hostname entropy (random-looking)', WEIGHTS.hostnameEntropy.score, 'entropy');
  if (features.pathEntropy > WEIGHTS.pathEntropy.threshold)
    add('High path entropy', WEIGHTS.pathEntropy.score, 'entropy');

  // ── Trust signals ─────────────────────────────────────────────────────
  if (features.isHTTPS) {
    add('HTTPS detected', WEIGHTS.isHTTPS.score, 'trust');
  }
  if (features.isLegitDomain) {
    add('Known legitimate domain', WEIGHTS.isLegitDomain.score, 'trust');
  }

  // ── Typosquat / homograph ─────────────────────────────────────────────
  if (features.typosquat.detected) {
    if (features.typosquat.type === 'homograph') {
      add(
        `Homograph attack mimicking "${features.typosquat.target}" (Unicode lookalike)`,
        WEIGHTS.homograph.score, 'content'
      );
    } else {
      add(
        `Typosquat of "${features.typosquat.target}" (edit distance: ${features.typosquat.distance})`,
        WEIGHTS.typosquat.score, 'content'
      );
    }
  }

  // ── DOM risk integration ──────────────────────────────────────────────
  let domRiskContribution = 0;
  if (domReport) {
    domRiskContribution = Math.round(domReport.totalDomRisk * 0.4);
    score += domRiskContribution;
    (domReport.summary || []).forEach(warning =>
      triggeredSignals.push({ signal: warning, points: 0, category: 'dom' })
    );
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const level = scoreToLevel(finalScore);

  return {
    score: finalScore,
    level,
    features,
    signals: triggeredSignals,
    domRiskContribution,
    breakdown: {
      structural: triggeredSignals.filter(s => s.category === 'structure').reduce((s, x) => s + Math.max(0, x.points), 0),
      content:    triggeredSignals.filter(s => s.category === 'content').reduce((s, x) => s + Math.max(0, x.points), 0),
      entropy:    triggeredSignals.filter(s => s.category === 'entropy').reduce((s, x) => s + Math.max(0, x.points), 0),
      trust:      triggeredSignals.filter(s => s.category === 'trust').reduce((s, x) => s + x.points, 0),
      dom:        domRiskContribution,
    },
    verdict: buildVerdict(level, triggeredSignals, features),
  };
}

function scoreToLevel(score) {
  if (score >= 70) return 'dangerous';
  if (score >= 45) return 'suspicious';
  if (score >= 20) return 'caution';
  return 'safe';
}

function buildVerdict(level, signals, features) {
  const topSignals = signals
    .filter(s => s.points > 0)
    .sort((a, b) => b.points - a.points)
    .slice(0, 3)
    .map(s => s.signal);

  if (features._dangerousScheme) {
    return `This URL uses a dangerous ${features._scheme}: scheme and should never be visited.`;
  }

  const verdicts = {
    dangerous:  `High phishing risk. ${topSignals[0] || 'Multiple suspicious indicators detected.'}`,
    suspicious: `Potentially suspicious. ${topSignals[0] || 'Exercise caution before entering any data.'}`,
    caution:    `Some unusual characteristics. ${topSignals[0] || 'Verify this site before sharing credentials.'}`,
    safe: features.isLegitDomain
      ? 'Recognized legitimate domain. Appears safe.'
      : 'No significant phishing indicators detected.',
  };
  return verdicts[level];
}
