# CIPHER Agent — Comprehensive Features & Capabilities Guide

**CIPHER** (*Contextual Intelligence for Phishing & Email Risk*) is a real-time cybersecurity and email intelligence framework built as a **Google Chrome Extension (Manifest V3)** backed by a **Python FastAPI Machine Learning, Dual Explainable AI (XAI), and Google Gemini LLM Engine**.

---

## Table of Contents
1. [System Architecture Overview](#1-system-architecture-overview)
2. [Gmail Pre-Open Inbox & In-Thread Protection UI](#2-gmail-pre-open-inbox--in-thread-protection-ui)
3. [Hybrid Machine Learning & NLP Detection Engine](#3-hybrid-machine-learning--nlp-detection-engine)
4. [Smart Email Categorization & Threat Subtyping](#4-smart-email-categorization--threat-subtyping)
5. [Dual Explainable AI (XAI): LIME vs. SHAP](#5-dual-explainable-ai-xai-lime-vs-shap)
6. [Gemini AI Enhancement Layer & Live Security Assistant](#6-gemini-ai-enhancement-layer--live-security-assistant)
7. [Active Learning & Per-Banner User Feedback Loop](#7-active-learning--per-banner-user-feedback-loop)
8. [Adversarial De-Obfuscation & Privacy Sanitization (DLP)](#8-adversarial-de-obfuscation--privacy-sanitization-dlp)
9. [Analytics Popup Dashboard & Standalone Workbench](#9-analytics-popup-dashboard--standalone-workbench)
10. [API Endpoints & Data Persistence](#10-api-endpoints--data-persistence)

---

## 1. System Architecture Overview

CIPHER operates across four tightly integrated components:

| Component | Module(s) | Core Responsibility |
| :--- | :--- | :--- |
| **Pre-Ingestion & DLP** | `backend/sanitizer.py` | Strips adversarial zero-width evasion characters, normalizes Cyrillic/Greek homoglyphs, and masks PII/secrets before LLM calls. |
| **Component 1: ML & Categorization** | `backend/feature_extractor.py`<br>`backend/detector.py`<br>`backend/categorizer.py` | Extracts 12 custom cybersecurity/NLP features + TF-IDF vectors, predicts phishing probability via Logistic Regression, and classifies emails into functional folders and threat subtypes. |
| **Component 2: Dual XAI** | `backend/detector.py`<br>`extension/content.js` | Generates both **SHAP** (global/structural pattern attributions) and **LIME** (local word/token attributions) explanations. |
| **Component 3: Gemini AI Layer** | `backend/llm_reasoner.py` | Translates raw XAI scores into human-readable insights, performs zero-shot social engineering analysis, and powers the live interactive Gmail security chatbot. |
| **Component 4: Chrome Extension UI** | `extension/content.js`<br>`extension/background.js`<br>`extension/popup.html`<br>`extension/styles.css` | Injects pre-open inbox badges, the category filter bar, in-thread banners, the Dual XAI modal, the feedback modal, and the Shadow-DOM floating chatbot into Gmail. |

---

## 2. Gmail Pre-Open Inbox & In-Thread Protection UI

### 2.1 Pre-Open Inbox Row Scanning (Unread & Read Emails)
- **Zero-Click Detection**: Automatically inspects `<tr class="zA">` inbox rows (both **unread `tr.zE`** and **read `tr.yO`** emails) as soon as Gmail loads, before the user ever opens a potentially dangerous message.
- **Inline Threat Verdict Badges**:
  - `🚨 <THREAT SUBTYPE> (<RISK>%)` (Red) — High-risk phishing email detected (e.g., `🚨 EXECUTIVE IMPERS (95%)`, `🚨 CREDENTIAL HARVT (85%)`, `🚨 MALICIOUS LINKS (85%)`).
  - `⚠️ REVIEW (<RISK>%)` / `⚠️ CHECK (<RISK>%)` (Amber) — Borderline or uncertain email requiring manual verification.
  - `✓ SAFE` (Neon Jade Green) — Verified benign correspondence.
- **Inline Category Badges**: Displays the email's functional category right next to the threat badge (e.g., `📂 Work`, `📂 Finance`, `📂 Security Alert`, `📂 Receipts / Orders`, `📂 Newsletters / Marketing`, `📂 General`).
- **SPA Navigation Persistence**: Caches row and thread scan results in memory (`row._cipherData`, `rowAnalysisCache`, `verifiedThreadCache`) and `chrome.storage.local` so badges remain visible when opening an email and clicking **Back** to return to the inbox or search list.

### 2.2 Reversible In-Inbox Category Filter Bar
- Injects a glassmorphic filter bar at the top of Gmail's main view with one-click filter chips:
  - `All` | `🚨 Phishing` | `⚠️ Review Needed` | `📂 Work` | `📂 Finance` | `📂 Security` | `📂 Receipts` | `📂 Newsletters`
- Filters inbox rows client-side in the DOM without altering or moving actual Gmail labels/folders.

### 2.3 Multi-Level In-Thread Security Banners
- When an email thread is opened, CIPHER scans the outer message container (`div.adn.ads`), reply containers (`div.h7`), and message bodies (`div.ii.gt`), injecting high-contrast glassmorphic banners that remain readable on both dark and white/light Gmail themes.
- Each banner displays:
  - **Verdict Header & Threat Subtype**
  - **Risk Pill** (`Risk: 0%` to `100%`)
  - **Category Pill** (`📂 Category`)
  - **Action Status Pill** (`Action Required: Do NOT Click / Report Threat`, `Needs Reply`, `FYI / Informational`, etc.)
  - **Executive TL;DR Summary Box**: A plain-language 1-sentence summary explaining *why* the email was flagged (e.g., Brand Impersonation or Reply-To Mismatch) and what the recipient should do.
  - **Action Buttons**:
    1. `📊 Dual XAI: LIME vs SHAP`
    2. `Ask Security Assistant ↗`
    3. `✏️ Wrong Category?`

---

## 3. Hybrid Machine Learning & NLP Detection Engine

Implemented in `backend/feature_extractor.py` and `backend/detector.py`, the detection pipeline combines **TF-IDF n-gram vectorization** with a **Logistic Regression classifier** and **12 engineered cybersecurity features**:

1. **Brand Impersonation & Display-Name Spoofing**: Detects when an email's display name or subject claims a well-known brand (PayPal, Google, Microsoft, Apple, Amazon, Netflix, Chase, Wells Fargo, Bank of America, DHL, FedEx, IRS, LinkedIn, Meta, Dropbox, DocuSign, CNN, BBC, Yahoo, eBay, Walmart, Twitter, etc.) while the actual sender domain does not match the official brand domain.
2. **Levenshtein Typosquatting Detection**: Flags lookalike sender domains (e.g., `paypa1-support.com`, `micros0ft-security.net`) that sit within a small edit distance of major brands.
3. **Reply-To vs. Sender Domain Mismatch**: Detects when replies are routed to an external/untrusted domain different from the visible sender domain (a classic Business Email Compromise and newsletter-hijacking indicator).
4. **Forwarded Header Origin Extraction**: Parses forwarded message snippets (`From: Name <user@domain.com>`) so forwarded phishing emails are evaluated against the true originator rather than the forwarding user.
5. **Suspicious Link & Redirector Inspection**:
   - Raw IP address URLs (`http://194.26.29.11/...`)
   - High-risk TLDs (`.xyz`, `.top`, `.ru`, `.cc`, `.cn`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.icu`, `.work`, `.loan`, `.click`, `.support`)
   - Abused free hosting/redirect domains (`spaces.live.com`, `narod.ru`, `blogspot.com`)
   - URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, `is.gd`)
   - `@` symbol credential-embedding tricks in URLs
6. **Anchor Text vs. Href Mismatch**: Flags links whose visible text displays one domain while the underlying `href` points to a completely different domain.
7. **Psychological Urgency & Time Coercion (`urgency_keywords`)**: Quantifies temporal pressure phrases (*"immediately"*, *"within 24 hours"*, *"urgent action required"*, *"final notice"*).
8. **Credential & Account Harvesting Triggers (`account_related`)**: Detects requests to *"verify your account"*, *"confirm your password"*, *"update billing details"*, or *"validate identity"*.
9. **Threat & Intimidation Language (`threat_language`)**: Identifies fear-inducing language such as *"account suspended"*, *"unauthorized login attempt"*, *"locked out"*, or *"legal action"*.
10. **Generic Impersonal Greetings (`generic_greetings`)**: Flags mass-phishing salutations (*"Dear Customer"*, *"Dear Valued Member"*, *"Dear Account Holder"*).
11. **Capitalization & Exclamation Density**: Measures alarmist formatting and excessive punctuation.
12. **Illicit Scam & Lure Keywords**: Detects pharmaceutical, dating, lottery, and miracle-product spam lures coupled with external links.

---

## 4. Smart Email Categorization & Threat Subtyping

Implemented in `backend/categorizer.py`, every email is assigned:

### 4.1 Functional Inbox Categories
- **`Work`**: Meetings, project updates, agendas, academic/internal department notices, colleague correspondence.
- **`Finance`**: Invoices, wire transfers, banking statements, billing updates, tax documents, payroll.
- **`Security Alert`**: Password resets, 2FA codes, login notifications, security advisories.
- **`Receipts / Orders`**: Order confirmations, shipping notifications, tracking numbers, purchase receipts.
- **`Newsletters / Marketing`**: Daily digests (e.g., *Daily Top 10*), promotions, subscriptions, event announcements.
- **`Social`**: Social media notifications, friend requests, community messages.
- **`General`**: General personal or miscellaneous correspondence.

### 4.2 Granular Phishing Threat Subtypes
When an email is flagged as `PHISHING`, CIPHER pinpoints the exact attack vector:
- **`Credential Harvesting`**: Fake login portals or password verification lures.
- **`Executive Impersonation (BEC)`**: Display-name spoofing, brand impersonation, or `Reply-To` domain hijacking.
- **`Invoice / Payment Fraud`**: Fake overdue invoices, wire transfer redirects, or gift-card requests.
- **`Account Takeover Alert Scam`**: Fake security alerts claiming an account will be suspended unless clicked.
- **`Malicious Link / Malware Delivery`**: Deceptive links, IP-hosted payloads, or suspicious redirect chains.
- **`Generic Phishing`**: Social engineering or scam lures outside the specific categories above.

### 4.3 Actionable Triage Status (`action_type`)
- `Action Required: Do NOT Click / Report Threat` (Phishing threats)
- `Action Required (Urgent)` (Legitimate time-sensitive items)
- `Needs Reply` (Questions or scheduling requests from legitimate senders)
- `Payment / Invoice Review` (Financial documents)
- `Manual Verification Recommended` (Uncertain/borderline messages)
- `FYI / Informational` (Standard safe emails and newsletters)

---

## 5. Dual Explainable AI (XAI): LIME vs. SHAP

Clicking **`📊 Dual XAI: LIME vs SHAP`** on any in-thread banner opens CIPHER's side-by-side interpretability modal:

| XAI Method | Scope | What It Explains | Visual Representation |
| :--- | :--- | :--- | :--- |
| **LIME**<br>*(Local Interpretable Model-agnostic Explanations)* | **Word / Token Level** | Perturbs words in the email to measure which specific words (e.g., `"verify"`, `"suspended"`, `"click"`, `"immediately"`) pushed the score toward Phishing vs. Safe. | • **Highlighted Email Text** with color-coded tokens.<br>• **Horizontal Contribution Bars** (Orange = increases phishing risk, Blue/Teal = decreases risk). |
| **SHAP**<br>*(SHapley Additive exPlanations)* | **Structural Pattern Level** | Computes game-theoretic Shapley attributions across structural and linguistic feature groups (`suspicious_links`, `sender_credibility`, `urgency_keywords`, `account_related`). | • **Horizontal Attribution Bars** ranking the top structural drivers (Red = risk-increasing, Green = risk-decreasing). |

---

## 6. Gemini AI Enhancement Layer & Live Security Assistant

Implemented in `backend/llm_reasoner.py` and isolated inside a **Shadow DOM** floating widget in Gmail:

### 6.1 Real-Time Conversational Security Chatbot (`CIPHER Assistant`)
- Accessible via the bottom-right floating shield button or the **`Ask Security Assistant ↗`** button on any banner.
- Powered by **Google Gemini (`gemini-3.1-flash-lite`, `gemini-3.5-flash`, `gemini-3.8-flash`)** via a zero-dependency REST client with automatic multi-model failover.
- **Full Contextual Grounding**: Every question you ask is answered using the active email's live context:
  - Sender address & display name
  - Subject line & body snippet
  - Extracted URLs & sender trust signals
  - Logistic Regression probability, category, threat subtype, and TL;DR summary
  - Top SHAP and LIME attribution drivers
  - Multi-turn conversation history
- **Free-Form & Preset Questions**: Supports both one-click prompt chips (*"LIME vs SHAP"*, *"Why flagged?"*, *"Verify sender"*, *"Check links"*) and any custom question typed in natural language (e.g., *"Why is a CNN newsletter coming from zamilsteel.com?"*, *"What is the category of this email?"*, *"Is it safe to click the unsubscribe link?"*).
- **Transparent Engine Attribution**: Labels each reply with **`Gemini Security AI`** when answered live by Gemini, or **`Offline Engine (Gemini unavailable)`** if the network/API is unreachable.

### 6.2 XAI Translation & Zero-Shot Pretexting Analysis
- Translates numerical SHAP/LIME feature weights into plain-English explanations (`human_readable_insight`).
- Identifies psychological social engineering tactics (`zero_shot_social_engineering_tactics`) and provides tailored safety instructions (`actionable_guidance`).

---

## 7. Active Learning & Per-Banner User Feedback Loop

Implemented in `extension/content.js` and `backend/feedback_store.py`:

- **Targeted Per-Banner Correction (`✏️ Wrong Category?`)**:
  - Clicking **`✏️ Wrong Category?`** on any of the in-thread banners opens a correction modal where the user can change:
    - **Security Verdict**: `✓ SAFE (Benign)`, `🚨 PHISHING (Malicious)`, or `⚠️ UNCERTAIN (Needs Review)`
    - **Correct Category**: `Work`, `Finance`, `Security Alert`, `Receipts / Orders`, `Newsletters / Marketing`, `Social`, `General`
    - **Threat Subtype** (when marked as Phishing)
    - **Optional Notes**
  - Updates **only the specific banner** where the button was clicked so multi-reply threads can maintain distinct verdicts for each message/reply.
- **Persistent JSONL Feedback Store (`backend/data/feedback_store.jsonl`)**:
  - Records every user override on disk.
  - Future analyses of emails from that sender/subject automatically consult `feedback_store.jsonl` and apply the user's learned correction.

---

## 8. Adversarial De-Obfuscation & Privacy Sanitization (DLP)

Implemented in `backend/sanitizer.py`:

- **Zero-Width Character Stripping**: Removes invisible Unicode characters (`\u200B`, `\u200C`, `\u200D`, `\uFEFF`, `\u00AD`, `\u2060`, directional marks) inserted by attackers to break keyword detection.
- **Homoglyph Normalization**: Maps Cyrillic and Greek lookalike characters (`а`, `е`, `о`, `р`, `с`, `х`, `і`, etc.) back to standard Latin ASCII before domain and keyword analysis.
- **Data Loss Prevention (PII & Secret Masking)**: Before any text is sent to the external Gemini API, `sanitize_pii_for_llm()` automatically redacts:
  - Email addresses (`[REDACTED_EMAIL]`)
  - Phone numbers (`[REDACTED_PHONE]`)
  - Credit card numbers (`[REDACTED_CC]`)
  - Social Security Numbers (`[REDACTED_SSN]`)
  - API keys (`AIza...`, `AQ....`, `sk-...`, `ghp_...` -> `[REDACTED_KEY]`)

---

## 9. Analytics Popup Dashboard & Standalone Workbench

### 9.1 Chrome Extension Popup (`extension/popup.html`, `extension/popup.js`)
Designed with a **Sapphire Blue, Ocean Blue, and Neon Jade Glassmorphism UI**:
- **Engine Health Indicator**: Live status badge (`Engine Online` / `Backend Offline`).
- **Real-Time Telemetry Cards**:
  - `Scanned`: Total emails analyzed in the session
  - `Phish Prob.`: Threat probability of the currently active email
  - `Overrides`: Count of active-learning user feedback corrections
- **Dynamic Urgency Indicator (`0 / 100`)**: Progress bar measuring temporal pressure and coercion intensity.
- **Category Distribution Breakdown**: Live counters for `Work`, `Finance`, `Security Alerts`, `Receipts / Orders`, `Newsletters`, and `Phishing Threats`.
- **Trusted Sender Allowlist Manager**: Collapsible panel to add/remove trusted domains (`@company.com`) or email addresses (`sender@gmail.com`) that bypass phishing alerts.
- **Mini Dual XAI Charts**: Compact LIME (Words) and SHAP (Patterns) bar charts for quick inspection.
- **Average Latency Footer**: Displays mean end-to-end inference time in milliseconds.

### 9.2 Standalone Web Testing Workbench (`demo_dashboard.html`)
- An interactive browser testing bench for evaluating preset phishing/benign test cases or pasting custom email payloads to inspect TF-IDF + Logistic Regression scores, SHAP/LIME graphs, and Gemini insights outside Gmail.

---

## 10. API Endpoints & Data Persistence

Served by FastAPI (`backend/main.py`) on `http://127.0.0.1:8000`:

| Method & Path | Description |
| :--- | :--- |
| `GET /api/v1/health` | Returns engine health status, active ML/XAI/LLM components, and framework version. |
| `POST /api/v1/analyze` | Runs full de-obfuscation, NLP feature extraction, Logistic Regression inference, categorization, SHAP/LIME attribution, feedback lookup, and LLM synthesis. |
| `POST /api/v1/chat` | Runs the interactive Gemini AI security assistant grounded in the active email's context and XAI metrics. |
| `POST /api/v1/feedback` | Records user category/verdict corrections to `backend/data/feedback_store.jsonl`. |
| `GET /api/v1/feedback/stats` | Returns total user override counts and category correction distributions. |

