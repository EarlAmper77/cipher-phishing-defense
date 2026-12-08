# CIPHER Chrome Web Store Submission Copy & Checklist

Use the ready-to-paste fields below in the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).

---

## 1. Store Listing Tab

- **Extension Name:** `CIPHER Phishing Defense & Security Assistant`
- **Summary / Short Description (119 / 132 chars max):**
  `Real-time Gmail phishing detection with ML, Dual XAI (SHAP & LIME), link disarming, and a DLP-safe Gemini AI assistant.`
- **Category:** `Productivity` (or `Privacy & Security`)
- **Language:** `English`

### Detailed Description (Copy-Paste)
```text
CIPHER is an AI-powered, real-time phishing defense and security assistant built natively for Gmail.

Instead of giving you opaque "unsafe" warnings, CIPHER scans incoming emails in real time, explains WHY an email is risky using Dual Explainable AI (LIME word highlights + SHAP structural patterns), and actively protects you from accidental clicks.

KEY FEATURES:
• Pre-Open Inbox Risk Badges & Category Filters — Instantly see Safe, Review, or Phishing risk badges and topic tags (Work, Finance, Security Alert, Receipts, Newsletters) right in your Gmail inbox.
• Pre-Open Confirmation Gate — Intercepts accidental clicks on high-risk phishing emails so you can inspect red flags before opening.
• Auto-Disarm Links (Safe Reading Mode) — Automatically disables clickable links inside flagged phishing emails, with a one-click unlock toggle if needed.
• Visual Typosquatting Diff — Highlights spoofed/lookalike sender domain characters in red compared against the official brand domain.
• Hover-to-Inspect Link Tooltips — Hover over any link in an opened email to reveal its true destination, URL shortener warnings, and mismatched anchor text.
• Dual XAI Breakdown (LIME vs. SHAP) — Inspect both specific trigger words and broader structural phishing patterns in one click.
• CIPHER Robot Security Assistant (Gemini AI) — Ask follow-up questions about an opened email or your entire inbox, spot repeated scam waves, check risky attachments, draft safe out-of-band verification messages, or paste suspicious links/SMS to check.
• Privacy-First Ephemeral DLP — Automatically redacts credit cards, SSNs, phone numbers, API keys, and email usernames before any on-demand Gemini chat query.
• Active Learning Overrides & Trusted Allowlist — Correct any verdict or category in one click and manage trusted senders directly from the popup.
```

---

## 2. Privacy Practices Tab (Copy-Paste Justifications)

- **Single Purpose Statement:**
  > CIPHER detects phishing emails directly inside Gmail, explains risk indicators using Dual XAI (SHAP/LIME) and an on-demand DLP-sanitized Gemini assistant, and protects users from malicious links.

- **Permission Justifications:**
  - **`storage`**: Stores user preferences (light/dark theme, trusted sender allowlist, telemetry counters, and temporary local scan cache) on the user's device.
  - **`activeTab`**: Allows the CIPHER toolbar popup to inspect and display the real-time scan status for the active Gmail tab.
  - **Host Permission (`https://mail.google.com/*`)**: Injects CIPHER's inbox badges, category filter bar, in-thread security banners, link disarming, hover tooltips, and floating Shadow DOM assistant strictly on Gmail web pages.
  - **Host Permission (`https://<your-backend-domain>/*`)**: Sends extracted email features and DLP-sanitized chat queries to CIPHER's HTTPS analysis API to compute ML verdicts, Dual XAI attributions, and on-demand Gemini assistant replies.

- **Data Usage Disclosures:**
  - Check **Website content** (only active Gmail email metadata/text for phishing scanning).
  - Certify all 3 **Limited Use** checkboxes (data is not sold to third parties, not used for purposes unrelated to phishing defense, and not used for creditworthiness/lending).

- **Privacy Policy URL:**
  - Enable **GitHub Pages** on your repo pointing to `/docs`, then paste:
    `https://<your-github-username>.github.io/<your-repo-name>/privacy_policy.html`

---

## 3. Ready Graphics in `store_assets/`
- **Store Icon (`128×128`):** `extension/icons/icon128.png`
- **Small Promo Tile (`440×280`):** `store_assets/promo_small_440x280.png`
- **Marquee Promo Tile (`1400×560`):** `store_assets/promo_marquee_1400x560.png`
- **Hero Presentation / Video Thumbnail (`1920×1080`):** `cipher_intro_thumbnail.png`
- **Screenshots (`1280×800`):** Capture 3–5 live Gmail screenshots (inbox view, in-thread banner + disarmed links, Dual XAI modal, and CIPHER robot assistant).
