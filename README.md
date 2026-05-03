# PhishSense v1

PhishSense is a browser extension that helps detect phishing risk in real time. It scores pages and links, warns about suspicious forms, keeps a scan history, and lets you trust or block domains directly from the popup.

## Features

- Real-time URL risk scoring
- URLhaus reputation checks
- Link hover previews
- Suspicious login and form warnings
- Local scan history
- Safelist for trusted domains
- Blocklist for domains you do not want to visit
- Full-page "Blocked by PhishSense" screen for blocked domains
- Subdomain blocking, so blocking `example.com` also blocks `login.example.com`
- Firefox-focused Manifest V3 support

## Blocked Domains

When you block a domain, PhishSense prevents further use of that website.

Blocked domains are handled in three ways:

- Open tabs matching the blocked domain are redirected immediately.
- Future visits to the domain are redirected before the page can be used.
- A content-script fallback replaces the page if a blocked site starts rendering.

The blocked page shows the blocked domain, the original URL, and safe actions such as opening a new tab, going back, or removing the block.

## Project Structure

```text
PhishSense-v1-fixed/
  api/
    reputationCheck.js
  icons/
  ml/
    classifier.js
  utils/
    domScanner.js
    urlFeatures.js
  background-firefox.js
  background.js
  blocked.html
  blocked.css
  blocked.js
  browser-polyfill.js
  content.js
  content.css
  manifest.json
  popup.html
  popup.css
  popup.js
```

## Installation in Firefox

1. Open Firefox.
2. Go to `about:debugging#/runtime/this-firefox`.
3. Click `Load Temporary Add-on`.
4. Select `manifest.json` from this folder.
5. Pin PhishSense to the toolbar if you want quick popup access.

Temporary Firefox add-ons are removed when Firefox restarts, so reload the extension from `about:debugging` during development.

## How to Use

1. Open any website.
2. Click the PhishSense extension icon.
3. Review the risk score, verdict, reputation status, and signals.
4. Use `Block Domain` to stop access to that domain.
5. Use `Trust Domain` for domains you know are safe.
6. Manage blocked and trusted domains from the `Lists` tab.

## Settings

The settings tab lets you control:

- Notifications
- Hover link previews
- Form protection
- Optional API keys

URLhaus checks work without an API key in the current Firefox background script.

## Development Notes

- The active Firefox background file is `background-firefox.js`.
- `background.js` is kept as an alternate/shared background implementation.
- Content scripts run at `document_start` so blocked domains can be stopped early.
- The blocked interstitial is implemented with `blocked.html`, `blocked.css`, and `blocked.js`.

## Version

Current version: `1.0.0`

## Author

Created by Satvik Das.
