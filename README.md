# PhishSense v1.0

A Firefox browser extension for real-time phishing detection. Scores pages and links using URL heuristics, DOM analysis, and live reputation lookups against the URLhaus malware database — no API key required.

---

## Features

**Link Hover Alerts**
Hover over any link to get an instant risk tooltip. Dangerous URLs (matched against URLhaus or scoring high on heuristics) show a bold red alert with the threat signal. Safe links get a quiet green indicator. The tooltip follows your cursor and auto-dismisses after 2.5 seconds.

**Page Scanning**
Open the popup on any page to see a full risk breakdown: a 0–100 score gauge, structural and content signal bars, reputation status from URLhaus, and a plain-English verdict. The scan runs automatically when a tab finishes loading.

**Form Protection**
Password and email forms are scanned inline. If a form submits credentials to an external domain, a warning banner is injected directly above the form before you can type anything.

**Block & Safe Lists**
Manually block or trust any domain from the popup. Blocked domains show a warning screen immediately when you visit them. Trusted domains are skipped during scoring.

**Scan History**
The History tab keeps a rolling log of the last 500 scanned URLs with their scores, risk levels, and timestamps.

**Badge Indicator**
The toolbar icon badge shows the risk score at a glance and turns red for dangerous pages, orange for suspicious, yellow for caution, and stays clear for safe pages.

---

## Installation

**Firefox (recommended)**

1. Download or clone this repository.
2. Open Firefox and go to `about:debugging`.
3. Click **This Firefox** → **Load Temporary Add-on**.
4. Select the `manifest.json` file inside the extension folder.
5. The PhishSense icon will appear in your toolbar.

> For permanent installation, the extension needs to be signed by Mozilla. Submit via [addons.mozilla.org](https://addons.mozilla.org) for production use.

**Chrome / Chromium**

1. Open Chrome and go to `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the extension folder.

---

## How Scoring Works

Each URL is scored 0–100 by combining two signals:

**Heuristic classifier** — examines the URL structure for known phishing patterns: IP addresses instead of hostnames, non-standard ports, suspicious keywords (`login`, `verify`, `secure`, etc.), risky TLDs (`.tk`, `.xyz`, `.top`, etc.), excessive subdomains, and URL length.

**URLhaus reputation check** — queries the [URLhaus](https://urlhaus.abuse.ch) public API (free, no key needed) in real time. A confirmed database match immediately sets the score to 95 and overrides the heuristic result.

| Score | Level | Badge |
|-------|-------|-------|
| 0–19 | Safe | — |
| 20–44 | Caution | Yellow |
| 45–69 | Suspicious | Orange |
| 70–100 | Dangerous | Red |

Well-known legitimate domains (Google, GitHub, Microsoft, etc.) are whitelisted and always return a score of 0.

---

## Project Structure

```
PhishSense-v1-fixed/
├── manifest.json           Extension manifest (MV3, Firefox/Chrome)
├── background-firefox.js   Background service worker — tab analysis, URLhaus checks, badge updates
├── content.js              Content script — link hover tooltips, form scanning, page banners
├── popup.js                Popup controller — scan UI, history, lists, settings
├── popup.html              Popup markup
├── popup.css               Popup styles
├── content.css             In-page tooltip and banner styles
├── browser-polyfill.js     WebExtensions polyfill for cross-browser compatibility
├── api/
│   └── reputationCheck.js  URLhaus API client
├── ml/
│   └── classifier.js       Heuristic scoring logic
└── utils/
    ├── urlFeatures.js      URL feature extraction
    └── domScanner.js       DOM analysis helpers
```

---

## Settings

All settings are accessible via the ⚙ icon in the popup.

| Setting | Default | Description |
|---------|---------|-------------|
| Hover previews | On | Show risk tooltip when hovering over links |
| Form protection | On | Inject warnings above suspicious credential forms |
| Notifications | On | Browser notifications for high-risk pages |

---

## Known Limitations

- URLhaus is queried on every hover and page load. On slow connections the hover tooltip may take 1–2 seconds to appear.
- The heuristic classifier scores URLs based on patterns only — it does not visit or render the target page. A cleverly constructed URL may score low even if the destination is malicious.
- Pages already open before the extension is installed will be scanned when the popup is opened for the first time (fallback analysis), rather than at page load.
- Extension pages (`about:`, `moz-extension://`, `chrome://`) are intentionally skipped.

---

## Changelog

### v1.0.0
- Initial release
- Real-time URLhaus reputation checks (no API key required)
- Fixed URLhaus `query_status` detection — `is_url` and `is_host` both correctly flagged as malicious
- Dangerous link hover tooltips now display with a solid red alert style
- Popup fallback analysis prevents "Could not analyze this page" on pre-loaded tabs
- Firefox MV3 Promise-based message passing throughout
- Expanded safe domain whitelist to reduce false positives

---

## Credits

Malware URL data provided by [URLhaus](https://urlhaus.abuse.ch) — a project by [abuse.ch](https://abuse.ch), free for non-commercial use.