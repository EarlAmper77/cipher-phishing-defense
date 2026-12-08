/**
 * CIPHER Content Script for Gmail.
 * - Parses Gmail DOM (Pre-open inbox list & active email thread) with debounced observation.
 * - Injects pre-open badges (<tr class="zA">) and in-thread alert banners.
 * - Encapsulates Floating Security Shield & Gemini AI Chat Widget in an isolated Shadow DOM.
 * - Strict Separation of Concerns: Zero Inline Styles (uses external styles.css).
 */

(function () {
  "use strict";

  const PROCESSED_INBOX_ATTR = "data-cipher-inbox-scanned";
  const PROCESSED_THREAD_ATTR = "data-cipher-thread-scanned";

  // Active email context for Gemini AI conversational grounding
  let currentActiveEmail = {
    sender: "",
    displayName: "",
    subject: "",
    body: "",
    urls: [],
    analysis: null
  };

  const CACHE_SCHEMA_VERSION = 5;

  // Chat conversation history
  const chatHistory = [];
  // Cross-view verified full-thread cache (ONLY populated by full open-thread scans & user feedback)
  const verifiedThreadCache = {};
  // Row-specific prescan cache keyed by sender + subject + snippet so returning from a thread restores badges in 0ms
  const rowAnalysisCache = {};
  // Prevents startup double-scan before chrome.storage.local cache hydration completes
  let cacheHydrated = false;
  // Tracks specific banner/container target for user feedback corrections
  let activeFeedbackTarget = null;
  // Tracks pending phishing row click intercepted by confirmation gate
  let pendingPhishOpen = null;
  // One-time bypass reference while programmatically re-dispatching an approved row click
  let bypassingPhishRow = null;
  // Session-approved phishing keys when user checks "Don't warn again for this email"
  const approvedPhishSessionKeys = new Set();
  // User-selected theme preference ("light" | "dark" | null for Gmail auto-harmony)
  let userThemePreference = null;
  // Cached inbox theme to avoid repeated getComputedStyle layout thrashing on every row
  let cachedInboxTheme = null;
  let cachedInboxThemeTs = 0;

  function detectActiveGmailAccount() {
    try {
      const titleMatch = (document.title || "").match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
      if (titleMatch) return titleMatch[1].toLowerCase();
      const acctEl = document.querySelector('a[aria-label*="@"][href*="SignOutOptions"], [data-email*="@"]');
      if (acctEl) {
        const raw = acctEl.getAttribute("data-email") || acctEl.getAttribute("aria-label") || "";
        const m = raw.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
        if (m) return m[1].toLowerCase();
      }
    } catch (_) {
      cacheHydrated = true;
    }
    return "";
  }

  function normalizeSubject(subject) {
    return (subject || "")
      .replace(/^(\s*(re|fwd|fw)\s*:\s*)+/i, "")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();
  }

  function computeThreadKeys(sender, subject) {
    const normSubj = normalizeSubject(subject);
    const normSender = (sender || "").trim().toLowerCase();
    const keys = [];
    if (normSender && normSender.includes("@") && normSubj) {
      keys.push(`pair::${normSender}::${normSubj}`);
    } else if (normSubj) {
      keys.push(`subj::${normSubj}`);
    }
    return keys;
  }

  function getVerifiedThreadData(sender, subject) {
    const keys = computeThreadKeys(sender, subject);
    for (const k of keys) {
      if (verifiedThreadCache[k]) return verifiedThreadCache[k];
    }
    return null;
  }

  // Hydrate persisted caches & theme preference on startup so navigating back/forth is instantaneous
  try {
    chrome.storage.local.get(["cipherCacheVersion", "persistedSubjectCache", "persistedRowCache", "cipherUiTheme", "cipherPopupTheme"], (res) => {
      if (chrome.runtime.lastError) {
        cacheHydrated = true;
        return;
      }
      const savedTheme = res && (res.cipherUiTheme || res.cipherPopupTheme);
      if (savedTheme === "dark" || savedTheme === "light") {
        userThemePreference = savedTheme;
      }
      if (res && res.cipherCacheVersion === CACHE_SCHEMA_VERSION) {
        if (res.persistedSubjectCache && typeof res.persistedSubjectCache === "object") {
          Object.assign(verifiedThreadCache, res.persistedSubjectCache);
        }
        if (res.persistedRowCache && typeof res.persistedRowCache === "object") {
          Object.assign(rowAnalysisCache, res.persistedRowCache);
        }
      } else {
        chrome.storage.local.set({
          cipherCacheVersion: CACHE_SCHEMA_VERSION,
          persistedSubjectCache: {},
          persistedRowCache: {}
        });
      }
      cacheHydrated = true;
      applyThemeEverywhere();
      runFullScanPass();
    });

    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      const themeChange = changes.cipherUiTheme || changes.cipherPopupTheme;
      if (themeChange) {
        const val = themeChange.newValue;
        userThemePreference = (val === "dark" || val === "light") ? val : null;
        applyThemeEverywhere();
      }
    });
  } catch (_) {}

  function persistRowCache() {
    try {
      const keys = Object.keys(rowAnalysisCache);
      const trimmed = {};
      keys.slice(-150).forEach((k) => {
        trimmed[k] = rowAnalysisCache[k];
      });
      chrome.storage.local.set({
        cipherCacheVersion: CACHE_SCHEMA_VERSION,
        persistedRowCache: trimmed
      });
    } catch (_) {
      cacheHydrated = true;
    }
  }

  function computeRowKey(sender, displayName, subject, snippet) {
    return `${(sender || displayName || "").trim().toLowerCase()}|${normalizeSubject(subject)}|${(snippet || "").trim().toLowerCase().slice(0, 60)}`;
  }

  // Shadow DOM host reference
  let widgetHost = null;
  let widgetShadow = null;
  let debounceTimer = null;
  let domObserver = null;
  let periodicScanTimer = null;

  function isExtensionContextValid() {
    try {
      return Boolean(typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.id);
    } catch (_) {
      return false;
    }
  }

  function teardownOrphanedScript() {
    if (debounceTimer) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (domObserver) {
      try { domObserver.disconnect(); } catch (_) {}
      domObserver = null;
    }
    if (periodicScanTimer) {
      clearInterval(periodicScanTimer);
      periodicScanTimer = null;
    }
  }

  function safeSendMessage(message, callback) {
    if (!isExtensionContextValid()) {
      teardownOrphanedScript();
      if (typeof callback === "function") callback(null);
      return;
    }
    try {
      chrome.runtime.sendMessage(message, (resp) => {
        if (!isExtensionContextValid()) {
          teardownOrphanedScript();
          if (typeof callback === "function") callback(null);
          return;
        }
        if (typeof callback === "function") callback(resp);
      });
    } catch (_) {
      teardownOrphanedScript();
      if (typeof callback === "function") callback(null);
    }
  }

  function playCipherIntroSplash() {
    const INTRO_DURATION_MS = 2000; // Fixed 2000ms duration before smooth dissolve-out
    const FADE_OUT_MS = 650;
    const POLL_INTERVAL_MS = 40;
    const MAX_WAIT_MS = 12000;
    const SESSION_KEY = "cipher_intro_played";

    try {
      if (sessionStorage.getItem(SESSION_KEY) === "true") return;
    } catch (_) {}

    if (!isExtensionContextValid()) return;
    if (document.getElementById("cipher-intro-splash")) return;

    const waitStartedAt = Date.now();
    const baseGifUrl = chrome.runtime.getURL("assets/cipher-intro.gif");
    // Preload GIF bytes in the background while Gmail finishes its native loader
    const preloadImg = new Image();
    preloadImg.src = baseGifUrl;

    function isGmailReady() {
      const mainEl = document.querySelector('div[role="main"]');
      if (!mainEl) return false;
      const loadingEl = document.getElementById("loading");
      if (!loadingEl) return true;
      try {
        const st = getComputedStyle(loadingEl);
        if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity || "1") < 0.95) {
          return true;
        }
        return loadingEl.getBoundingClientRect().height === 0;
      } catch (_) {
        return true;
      }
    }

    function mountSplash() {
      if (!isExtensionContextValid()) return;
      if (document.getElementById("cipher-intro-splash")) return;

      try {
        sessionStorage.setItem(SESSION_KEY, "true");
      } catch (_) {}

      const overlay = document.createElement("div");
      overlay.id = "cipher-intro-splash";
      overlay.className = "cipher-intro-splash";
      overlay.setAttribute("role", "status");
      overlay.setAttribute("aria-label", "Initializing CIPHER Threat Engine");
      overlay.title = "Click anywhere to skip";
      overlay.style.setProperty("--cipher-intro-duration", `${INTRO_DURATION_MS}ms`);

      const inner = document.createElement("div");
      inner.className = "cipher-intro-inner";

      const gifUrl = `${baseGifUrl}?t=${Date.now()}`;
      const img = document.createElement("img");
      img.className = "cipher-intro-logo";
      img.alt = "CIPHER Logo Reveal";
      img.src = gifUrl;
      img.addEventListener("error", () => {
        const fallback = document.createElement("div");
        fallback.className = "cipher-intro-fallback";
        fallback.innerHTML = `
          <svg width="88" height="88" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="m9 12 2 2 4-4"/>
          </svg>
        `;
        img.replaceWith(fallback);
      });

      const caption = document.createElement("div");
      caption.className = "cipher-intro-caption";
      caption.innerText = "Initializing CIPHER Threat Engine...";

      const progressTrack = document.createElement("div");
      progressTrack.className = "cipher-intro-progress";
      progressTrack.innerHTML = '<div class="cipher-intro-progress-fill"></div>';

      const skipHint = document.createElement("div");
      skipHint.className = "cipher-intro-skip";
      skipHint.innerText = "Click anywhere to skip";

      inner.appendChild(img);
      inner.appendChild(caption);
      inner.appendChild(progressTrack);
      inner.appendChild(skipHint);
      overlay.appendChild(inner);
      document.body.appendChild(overlay);

      // Trigger smooth GPU-accelerated fade-in on next animation frame
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          overlay.classList.add("is-visible");
        });
      });

      let dismissed = false;
      let autoTimer = null;

      function dismissSplash() {
        if (dismissed) return;
        dismissed = true;
        if (autoTimer) {
          clearTimeout(autoTimer);
          autoTimer = null;
        }
        overlay.classList.remove("is-visible");
        overlay.classList.add("is-fading");
        setTimeout(() => {
          if (overlay && overlay.parentNode) {
            overlay.remove();
          }
        }, FADE_OUT_MS + 50);
      }

      overlay.addEventListener("click", dismissSplash);
      autoTimer = setTimeout(dismissSplash, INTRO_DURATION_MS);
    }

    if (isGmailReady()) {
      mountSplash();
      return;
    }

    let settled = false;
    let loadingObserver = null;
    const finishWait = () => {
      if (settled) return;
      settled = true;
      clearInterval(pollTimer);
      if (loadingObserver) {
        try { loadingObserver.disconnect(); } catch (_) {}
        loadingObserver = null;
      }
      if (document.querySelector('div[role="main"]')) {
        mountSplash();
      }
    };

    const pollTimer = setInterval(() => {
      if (!isExtensionContextValid()) {
        clearInterval(pollTimer);
        if (loadingObserver) {
          try { loadingObserver.disconnect(); } catch (_) {}
        }
        return;
      }
      if (isGmailReady() || (Date.now() - waitStartedAt) >= MAX_WAIT_MS) {
        finishWait();
      }
    }, POLL_INTERVAL_MS);

    try {
      loadingObserver = new MutationObserver(() => {
        if (isGmailReady()) finishWait();
      });
      loadingObserver.observe(document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ["style", "class"]
      });
    } catch (_) {}
  }

  function init() {
    playCipherIntroSplash();
    createShadowWidget();
    initPhishClickInterceptor();
    initObserver();
  }

  // =========================================================================
  // 1. SHADOW DOM FLOATING CHATBOX WIDGET BUILDER
  // =========================================================================
  function createShadowWidget() {
    if (document.getElementById("cipher-chat-root")) return;

    widgetHost = document.createElement("div");
    widgetHost.id = "cipher-chat-root";
    widgetHost.className = "cipher-widget-host";
    // Keep host hidden until external styles.css loads to prevent unstyled FOUC during Gmail boot
    widgetHost.style.visibility = "hidden";
    widgetHost.style.opacity = "0";
    document.body.appendChild(widgetHost);

    // Attach open Shadow DOM
    widgetShadow = widgetHost.attachShadow({ mode: "open" });

    // Critical inline hide rules prevent any modal text flash before styles.css finishes loading
    const criticalStyle = document.createElement("style");
    criticalStyle.textContent = ".chatbox-window,.cipher-modal-backdrop,.feedback-modal-overlay,.phish-confirm-overlay,.cipher-toast{display:none;}";
    widgetShadow.appendChild(criticalStyle);

    // Link external styles.css from extension web accessible resources
    const linkEl = document.createElement("link");
    linkEl.rel = "stylesheet";
    linkEl.href = chrome.runtime.getURL("styles.css");
    const revealWidget = () => {
      if (!widgetHost) return;
      widgetHost.style.visibility = "";
      widgetHost.style.opacity = "";
    };
    linkEl.addEventListener("load", revealWidget);
    linkEl.addEventListener("error", revealWidget);
    setTimeout(revealWidget, 1200);
    widgetShadow.appendChild(linkEl);

    // Render Widget Container
    const robotWaveUrl = chrome.runtime.getURL("assets/cipher-robot-wave.webp");
    const container = document.createElement("div");
    container.className = "widget-shell";
    container.innerHTML = `
      <!-- Floating CIPHER Robot Trigger Button -->
      <button type="button" class="floating-trigger-btn" id="chat-trigger-btn" data-theme="light" title="Ask CIPHER AI about this email" aria-label="Open CIPHER Security Assistant">
        <img class="trigger-robot-gif" src="${robotWaveUrl}" alt="CIPHER Security Assistant" draggable="false">
        <span class="trigger-badge" id="threat-indicator-dot" style="display: none;"></span>
      </button>

      <!-- Chatbox Window Container -->
      <div class="chatbox-window" id="chatbox-window" data-theme="light">
        <!-- Header -->
        <div class="chatbox-header">
          <div class="chatbox-title-group">
            <div class="chatbox-avatar" aria-hidden="true">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <path d="m9 12 2 2 4-4"/>
              </svg>
            </div>
            <div>
              <div class="chatbox-title-row">
                <div class="chatbox-title">CIPHER Assistant</div>
                <span class="chatbox-mode-badge" id="chatbox-mode-badge">Inbox Overview Mode</span>
              </div>
              <div class="chatbox-subtitle">Powered by Gemini AI &amp; Dual XAI</div>
            </div>
          </div>
          <div class="chatbox-header-actions">
            <button type="button" class="chatbox-theme-btn" id="chatbox-theme-btn" title="Switch to Dark Mode" aria-label="Toggle dark or light mode">
              <svg class="theme-icon-moon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
              </svg>
              <svg class="theme-icon-sun" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="5"/>
                <line x1="12" y1="1" x2="12" y2="3"/>
                <line x1="12" y1="21" x2="12" y2="23"/>
                <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/>
                <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/>
                <line x1="1" y1="12" x2="3" y2="12"/>
                <line x1="21" y1="12" x2="23" y2="12"/>
                <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/>
                <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>
              </svg>
            </button>
            <button type="button" class="chatbox-clear-btn" id="chatbox-clear-btn" title="Clear conversation">Clear</button>
            <button type="button" class="chatbox-close-btn" id="chatbox-close-btn" title="Close (Esc)" aria-label="Close assistant">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
              </svg>
            </button>
          </div>
        </div>

        <!-- Active Context Ribbon -->
        <div class="chat-context-ribbon">
          <span id="context-email-summary">No email active</span>
          <span class="context-status-pill" id="context-status-pill">Standby</span>
        </div>

        <!-- Messages Area -->
        <div class="chatbox-messages" id="chatbox-messages">
          <div class="message-row assistant">
            <div class="message-bubble">Hello! I am your CIPHER Security Assistant. Ask me to summarize your inbox risks, inspect any opened email, check suspicious links, or draft safe verifications.</div>
            <div class="message-meta">AI Security Model</div>
          </div>
        </div>

        <!-- Quick Prompt Chips (Horizontal Scroller with Left/Right Arrows) -->
        <div class="quick-prompts-wrap" id="quick-prompts-wrap">
          <button type="button" class="qp-scroll-btn qp-scroll-btn--left is-hidden" id="qp-scroll-left" title="Scroll suggestions left" aria-label="Scroll suggestions left">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="15 18 9 12 15 6"/>
            </svg>
          </button>
          <div class="quick-prompts" id="quick-prompts-list">
            <button type="button" class="prompt-chip" data-prompt="Explain the Dual LIME vs SHAP XAI findings for this email.">LIME vs SHAP</button>
            <button type="button" class="prompt-chip" data-prompt="Why did Logistic Regression flag this email?">Why flagged?</button>
            <button type="button" class="prompt-chip" data-prompt="Is the sender domain authentic or spoofed?">Verify sender</button>
            <button type="button" class="prompt-chip" data-prompt="Are there dangerous links or redirects?">Check links</button>
          </div>
          <button type="button" class="qp-scroll-btn qp-scroll-btn--right" id="qp-scroll-right" title="Scroll suggestions right" aria-label="Scroll suggestions right">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="9 18 15 12 9 6"/>
            </svg>
          </button>
        </div>

        <!-- Input Bar Form -->
        <form class="chatbox-input-form" id="chat-input-form">
          <input type="text" class="chat-input" id="chat-user-input" placeholder="Ask about this email..." autocomplete="off">
          <button type="submit" class="chat-send-btn" id="chat-send-btn" title="Send" aria-label="Send message">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="22" y1="2" x2="11" y2="13"/>
              <polygon points="22 2 15 22 11 13 2 9 22 2"/>
            </svg>
          </button>
        </form>
      </div>

      <!-- Dual-Explanation Approach Modal Overlay (Redesigned Native Harmony) -->
      <div class="cipher-modal-backdrop" id="xai-modal-overlay">
        <div class="cipher-xai-modal" id="cipher-xai-modal" data-theme="light" role="dialog" aria-labelledby="cx-modal-title">
          <div class="cx-header">
            <div>
              <h2 class="cx-title" id="cx-modal-title">Dual-Explanation Analysis: LIME vs. SHAP</h2>
              <p class="cx-subtitle">Comparing word-level triggers against broader structural phishing patterns</p>
            </div>
            <button type="button" class="cx-close" id="xai-modal-close-btn" aria-label="Close modal">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
              </svg>
            </button>
          </div>

          <div class="cx-preview">
            <span class="cx-preview-label">Analyzed Message Excerpt</span>
            <div class="cx-preview-body" id="modal-email-body"></div>
          </div>

          <div class="cx-grid">
            <div class="cx-panel">
              <h3 class="cx-panel-title">LIME Word Attributions</h3>
              <p class="cx-panel-desc">Specific tokens pushing the prediction toward phishing or safe</p>
              <div class="cx-bar-list" id="modal-lime-bars"></div>
            </div>

            <div class="cx-panel">
              <h3 class="cx-panel-title">SHAP Structural Drivers</h3>
              <p class="cx-panel-desc">Game-theoretic feature contributions across 17 security signals</p>
              <div class="cx-bar-list" id="modal-shap-bars"></div>
            </div>
          </div>

          <div class="cx-footer">
            <div class="cx-legend">
              <span class="cx-legend-item"><span class="cx-dot cx-dot--risk"></span>Increases Phishing Risk (+)</span>
              <span class="cx-legend-item"><span class="cx-dot cx-dot--safe"></span>Indicates Legitimate (-)</span>
            </div>
            <span id="modal-xai-latency">Local XAI Engine</span>
          </div>
        </div>
      </div>

      <!-- Feedback Correction Modal Overlay (Active Learning Loop) -->
      <div class="feedback-modal-overlay" id="feedback-modal-overlay">
        <div class="feedback-modal-card" id="feedback-modal-card" data-theme="light" role="dialog" aria-labelledby="feedback-modal-title">
          <div class="feedback-modal-header">
            <div class="feedback-modal-title" id="feedback-modal-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 20h9"/>
                <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>
              </svg>
              Correct Category &amp; Verdict
            </div>
            <button type="button" class="feedback-modal-close-btn" id="feedback-modal-close-btn" aria-label="Close feedback modal">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
              </svg>
            </button>
          </div>
          <div class="feedback-modal-body">
            <p class="feedback-modal-desc">
              Help calibrate CIPHER AI. If this email was misclassified or assigned the wrong category, submit your correction below.
            </p>

            <div class="feedback-form-group">
              <label class="feedback-label" for="feedback-verdict-select">Threat Verdict</label>
              <select class="feedback-select" id="feedback-verdict-select">
                <option value="BENIGN">Safe (Benign)</option>
                <option value="PHISHING">Phishing (Threat)</option>
                <option value="UNCERTAIN">Uncertain / Review</option>
              </select>
            </div>

            <div class="feedback-form-group">
              <label class="feedback-label" for="feedback-category-select">Email Category</label>
              <select class="feedback-select" id="feedback-category-select">
                <option value="Work">Work / Collaboration</option>
                <option value="Finance">Finance / Invoicing</option>
                <option value="Security Alert">Security Alert / 2FA</option>
                <option value="Receipts / Orders">Receipts &amp; Orders</option>
                <option value="Newsletters / Marketing">Newsletters &amp; Marketing</option>
                <option value="Social">Social &amp; Personal</option>
                <option value="General">General</option>
              </select>
            </div>

            <div class="feedback-form-group" id="feedback-subtype-group" style="display: none;">
              <label class="feedback-label" for="feedback-subtype-select">Threat Subtype</label>
              <select class="feedback-select" id="feedback-subtype-select">
                <option value="Credential Harvesting">Credential Harvesting</option>
                <option value="Invoice / Payment Fraud">Invoice / Payment Fraud</option>
                <option value="Executive Impersonation (BEC)">Executive Impersonation (BEC)</option>
                <option value="Malicious Links & Attachments">Malicious Links &amp; Attachments</option>
                <option value="Generic Phishing">Generic Phishing</option>
              </select>
            </div>

            <div class="feedback-form-group">
              <label class="feedback-label" for="feedback-notes-input">Optional Notes / Reason</label>
              <input type="text" class="feedback-input" id="feedback-notes-input" placeholder="e.g. Known vendor, wrong urgency lure...">
            </div>

            <div class="feedback-modal-actions">
              <button type="button" class="feedback-cancel-btn" id="feedback-cancel-btn">Cancel</button>
              <button type="button" class="feedback-submit-btn" id="feedback-submit-btn">Save Correction</button>
            </div>
          </div>
        </div>
      </div>

      <!-- Phishing Open-Confirmation Gate Modal -->
      <div class="phish-confirm-overlay" id="phish-confirm-overlay">
        <div class="phish-confirm-card" id="phish-confirm-card" data-theme="light" role="alertdialog" aria-modal="true" aria-labelledby="cpc-modal-title">
          <div class="cpc-header">
            <div class="cpc-header-left">
              <span class="cpc-icon-badge" aria-hidden="true">
                <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                  <line x1="12" y1="8" x2="12" y2="12"/>
                  <line x1="12" y1="16" x2="12.01" y2="16"/>
                </svg>
              </span>
              <div>
                <h2 class="cpc-title" id="cpc-modal-title">Potential Phishing Email Detected</h2>
                <div class="cpc-pills">
                  <span class="cpc-pill cpc-pill--risk" id="cpc-risk-pill">Phishing · --%</span>
                  <span class="cpc-pill" id="cpc-subtype-pill">Phishing</span>
                  <span class="cpc-pill" id="cpc-depth-pill">Pre-Scan</span>
                </div>
              </div>
            </div>
            <button type="button" class="cpc-close-btn" id="cpc-close-btn" aria-label="Stay safe and close">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
              </svg>
            </button>
          </div>

          <div class="cpc-body">
            <div class="cpc-email-card">
              <div class="cpc-email-row">
                <span class="cpc-email-label">From</span>
                <span class="cpc-email-val" id="cpc-sender-val">Unknown sender</span>
              </div>
              <div class="cpc-email-row">
                <span class="cpc-email-label">Subject</span>
                <span class="cpc-email-val" id="cpc-subject-val">(No subject)</span>
              </div>
            </div>

            <div class="cpc-reason-box" id="cpc-reason-text">
              This email triggered high-risk phishing indicators. Are you sure you want to open it?
            </div>

            <div class="cpc-signals-wrap" id="cpc-signals-list"></div>

            <div class="cpc-safety-note">
              If you choose to open this email, do not click embedded links, download attachments, or enter any passwords.
            </div>

            <label class="cpc-remember-label">
              <input type="checkbox" class="cpc-remember-checkbox" id="cpc-remember-checkbox">
              <span>Don't warn again for this email during this session</span>
            </label>
          </div>

          <div class="cpc-footer">
            <div class="cpc-footer-left">
              <button type="button" class="cpc-btn cpc-btn--ghost" id="cpc-inspect-xai-btn" title="Inspect LIME &amp; SHAP signals without opening the email">
                Inspect XAI
              </button>
              <button type="button" class="cpc-btn cpc-btn--safe-mark" id="cpc-mark-safe-btn" title="Override false positive as Safe">
                Mark Safe
              </button>
            </div>
            <div class="cpc-footer-right">
              <button type="button" class="cpc-btn cpc-btn--danger" id="cpc-proceed-btn">Open Anyway</button>
              <button type="button" class="cpc-btn cpc-btn--primary-safe" id="cpc-cancel-btn">Stay Safe</button>
            </div>
          </div>
        </div>
      </div>

      <!-- Toast Notification -->
      <div class="cipher-toast" id="cipher-toast" data-theme="light"></div>
    `;

    widgetShadow.appendChild(container);
    syncShadowWidgetTheme();
    setupWidgetEvents();
  }

  function setupWidgetEvents() {
    const triggerBtn = widgetShadow.getElementById("chat-trigger-btn");
    const closeBtn = widgetShadow.getElementById("chatbox-close-btn");
    const clearBtn = widgetShadow.getElementById("chatbox-clear-btn");
    const chatThemeBtn = widgetShadow.getElementById("chatbox-theme-btn");
    const chatWindow = widgetShadow.getElementById("chatbox-window");
    const chatForm = widgetShadow.getElementById("chat-input-form");
    const chatInput = widgetShadow.getElementById("chat-user-input");
    const quickChips = widgetShadow.querySelectorAll(".prompt-chip");

    if (chatThemeBtn) {
      chatThemeBtn.addEventListener("click", () => {
        toggleUiTheme(chatWindow);
      });
    }

    // Toggle chatbox visibility
    triggerBtn.addEventListener("click", () => {
      syncShadowWidgetTheme();
      syncChatModeUI();
      chatWindow.classList.toggle("is-open");
      if (chatWindow.classList.contains("is-open")) {
        chatInput.focus();
      }
    });

    closeBtn.addEventListener("click", () => {
      chatWindow.classList.remove("is-open");
    });

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        chatHistory.length = 0;
        const messagesContainer = widgetShadow.getElementById("chatbox-messages");
        if (messagesContainer) {
          messagesContainer.innerHTML = `
            <div class="message-row assistant">
              <div class="message-bubble">Conversation cleared. Ask me anything about your inbox risks, active email safety, links, or Dual XAI breakdown.</div>
              <div class="message-meta">AI Security Model</div>
            </div>
          `;
        }
      });
    }

    // Dual XAI Modal events
    const xaiModal = widgetShadow.getElementById("xai-modal-overlay");
    const xaiModalClose = widgetShadow.getElementById("xai-modal-close-btn");
    if (xaiModalClose && xaiModal) {
      xaiModalClose.addEventListener("click", () => {
        xaiModal.classList.remove("is-open");
      });
      xaiModal.addEventListener("click", (e) => {
        if (e.target === xaiModal) {
          xaiModal.classList.remove("is-open");
        }
      });
    }

    // Feedback Modal events
    const feedbackModal = widgetShadow.getElementById("feedback-modal-overlay");
    const feedbackClose = widgetShadow.getElementById("feedback-modal-close-btn");
    const feedbackCancel = widgetShadow.getElementById("feedback-cancel-btn");
    const feedbackSubmit = widgetShadow.getElementById("feedback-submit-btn");
    const feedbackVerdict = widgetShadow.getElementById("feedback-verdict-select");
    const feedbackSubtypeGroup = widgetShadow.getElementById("feedback-subtype-group");

    if (feedbackClose && feedbackModal) {
      feedbackClose.addEventListener("click", () => feedbackModal.classList.remove("is-open"));
    }
    if (feedbackCancel && feedbackModal) {
      feedbackCancel.addEventListener("click", () => feedbackModal.classList.remove("is-open"));
    }
    if (feedbackModal) {
      feedbackModal.addEventListener("click", (e) => {
        if (e.target === feedbackModal) {
          feedbackModal.classList.remove("is-open");
        }
      });
    }

    // Phishing Open-Confirmation Gate events
    const phishConfirmModal = widgetShadow.getElementById("phish-confirm-overlay");
    const cpcCloseBtn = widgetShadow.getElementById("cpc-close-btn");
    const cpcCancelBtn = widgetShadow.getElementById("cpc-cancel-btn");
    const cpcProceedBtn = widgetShadow.getElementById("cpc-proceed-btn");
    const cpcInspectXaiBtn = widgetShadow.getElementById("cpc-inspect-xai-btn");
    const cpcMarkSafeBtn = widgetShadow.getElementById("cpc-mark-safe-btn");

    const closePhishConfirm = () => {
      if (phishConfirmModal) phishConfirmModal.classList.remove("is-open");
      pendingPhishOpen = null;
    };

    if (cpcCloseBtn) cpcCloseBtn.addEventListener("click", closePhishConfirm);
    if (cpcCancelBtn) cpcCancelBtn.addEventListener("click", closePhishConfirm);
    if (phishConfirmModal) {
      phishConfirmModal.addEventListener("click", (e) => {
        if (e.target === phishConfirmModal) closePhishConfirm();
      });
    }
    if (cpcProceedBtn) {
      cpcProceedBtn.addEventListener("click", handleConfirmOpenPhish);
    }
    if (cpcInspectXaiBtn) {
      cpcInspectXaiBtn.addEventListener("click", handleConfirmInspectXai);
    }
    if (cpcMarkSafeBtn) {
      cpcMarkSafeBtn.addEventListener("click", handleConfirmMarkSafe);
    }

    // Escape key closes open modals or chat window
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      if (phishConfirmModal && phishConfirmModal.classList.contains("is-open")) {
        closePhishConfirm();
      } else if (feedbackModal && feedbackModal.classList.contains("is-open")) {
        feedbackModal.classList.remove("is-open");
      } else if (xaiModal && xaiModal.classList.contains("is-open")) {
        xaiModal.classList.remove("is-open");
      } else if (chatWindow && chatWindow.classList.contains("is-open")) {
        chatWindow.classList.remove("is-open");
      }
    });
    if (feedbackVerdict && feedbackSubtypeGroup) {
      feedbackVerdict.addEventListener("change", () => {
        feedbackSubtypeGroup.style.display = feedbackVerdict.value === "PHISHING" ? "block" : "none";
      });
    }
    if (feedbackSubmit) {
      feedbackSubmit.addEventListener("click", handleFeedbackSubmit);
    }

    // Quick prompt chips & horizontal scroller controls
    const quickPromptsList = widgetShadow.getElementById("quick-prompts-list");
    const qpScrollLeftBtn = widgetShadow.getElementById("qp-scroll-left");
    const qpScrollRightBtn = widgetShadow.getElementById("qp-scroll-right");

    const updateQuickPromptScrollBtns = () => {
      if (!quickPromptsList) return;
      const maxScroll = quickPromptsList.scrollWidth - quickPromptsList.clientWidth;
      if (qpScrollLeftBtn) {
        qpScrollLeftBtn.classList.toggle("is-hidden", quickPromptsList.scrollLeft <= 2);
      }
      if (qpScrollRightBtn) {
        qpScrollRightBtn.classList.toggle("is-hidden", maxScroll <= 2 || quickPromptsList.scrollLeft >= maxScroll - 2);
      }
    };
    widgetShadow._updateQuickPromptScrollBtns = updateQuickPromptScrollBtns;

    if (quickPromptsList) {
      quickPromptsList.addEventListener("scroll", updateQuickPromptScrollBtns, { passive: true });
      quickPromptsList.addEventListener("wheel", (e) => {
        if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
          e.preventDefault();
          quickPromptsList.scrollLeft += e.deltaY;
          updateQuickPromptScrollBtns();
        }
      }, { passive: false });
      // Delegate chip clicks so dynamically swapped Inbox/Thread chips always work
      quickPromptsList.addEventListener("click", (e) => {
        const chip = e.target && e.target.closest ? e.target.closest(".prompt-chip") : null;
        if (!chip) return;
        const text = chip.getAttribute("data-prompt") || chip.innerText.trim();
        if (text) sendUserMessage(text);
      });
      if (qpScrollLeftBtn) {
        qpScrollLeftBtn.addEventListener("click", () => {
          quickPromptsList.scrollBy({ left: -160, behavior: "smooth" });
        });
      }
      if (qpScrollRightBtn) {
        qpScrollRightBtn.addEventListener("click", () => {
          quickPromptsList.scrollBy({ left: 160, behavior: "smooth" });
        });
      }
      if (triggerBtn) {
        triggerBtn.addEventListener("click", () => setTimeout(updateQuickPromptScrollBtns, 30));
      }
      if (typeof ResizeObserver !== "undefined") {
        new ResizeObserver(updateQuickPromptScrollBtns).observe(quickPromptsList);
      }
      setTimeout(() => {
        syncChatModeUI();
        updateQuickPromptScrollBtns();
      }, 50);
    }

    // Form submission
    chatForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const text = chatInput.value.trim();
      if (!text) return;
      chatInput.value = "";
      sendUserMessage(text);
    });
  }

  const INBOX_MODE_CHIPS = [
    { label: "Summarize my inbox risk", prompt: "Summarize my inbox risk" },
    { label: "What are my top threats?", prompt: "What are my top threats?" },
    { label: "Any safe urgent emails?", prompt: "Any safe urgent emails?" },
    { label: "Spot repeated scams", prompt: "Spot repeated scams or coordinated attack waves in my inbox." },
    { label: "Risky attachments?", prompt: "Are there any risky attachments in my inbox?" },
    { label: "Generate IT threat report", prompt: "Generate a copy-pasteable IT threat incident report of all flagged phishing emails." },
    { label: "Test my phishing skills", prompt: "Test my phishing skills with a quick 3-question mini-quiz." }
  ];

  const THREAD_MODE_CHIPS = [
    { label: "Why flagged?", prompt: "Why did Logistic Regression flag this email?" },
    { label: "LIME vs SHAP", prompt: "Explain the Dual LIME vs SHAP XAI findings for this email." },
    { label: "Verify sender", prompt: "Is the sender domain authentic or spoofed?" },
    { label: "Check links", prompt: "Are there dangerous links or redirects?" },
    { label: "Help me verify safely", prompt: "Draft a short out-of-band Slack/Teams/SMS message so I can verify this email safely outside email." }
  ];

  let lastRenderedChatMode = null;

  function isEmailThreadOpen() {
    const threadNodes = document.querySelectorAll('div[role="main"] div.adn.ads, div[role="main"] div.h7');
    for (const node of threadNodes) {
      if (node.getBoundingClientRect().height > 0) return true;
    }
    return false;
  }

  function collectInboxContextSnapshot() {
    const rows = Array.from(document.querySelectorAll("tr.zA, tr.zE, tr.yO"));
    const snapshot = [];
    for (const row of rows) {
      if (snapshot.length >= 25) break;
      const rect = row.getBoundingClientRect();
      if (rect.height <= 0) continue;

      const meta = extractRowDisplayMeta(row);
      const data = row._cipherData || null;
      const riskScore = data && typeof data.p_phish === "number"
        ? data.p_phish
        : Number(row.getAttribute("data-cipher-risk") || 0);
      const category = (data && data.category) || row.getAttribute("data-cipher-category") || "General";
      const threatSubtype = (data && data.threat_subtype) || row.getAttribute("data-cipher-subtype") || null;
      const verdict = (data && data.verdict) || row.getAttribute("data-cipher-verdict") || (riskScore >= 0.5 ? "PHISHING" : "BENIGN");

      const attachments = [];
      row.querySelectorAll("span.brc, div.brd span[title], div.brd").forEach((chip) => {
        const fname = (chip.getAttribute("title") || chip.innerText || "").trim();
        if (fname && !attachments.includes(fname) && fname.length <= 120) {
          attachments.push(fname);
        }
      });

      if (!meta.sender && !meta.subject) continue;
      snapshot.push({
        sender: meta.sender || meta.displayName || "Unknown",
        subject: meta.subject || "(No subject)",
        category: category,
        threat_subtype: threatSubtype,
        risk_score: Number(riskScore.toFixed(4)),
        verdict: verdict,
        attachments: attachments
      });
    }
    return snapshot;
  }

  function syncChatModeUI() {
    if (!widgetShadow) return;
    const mode = isEmailThreadOpen() ? "thread" : "inbox";
    const modeBadge = widgetShadow.getElementById("chatbox-mode-badge");
    const quickPromptsList = widgetShadow.getElementById("quick-prompts-list");
    const chatInput = widgetShadow.getElementById("chat-user-input");

    if (modeBadge) {
      modeBadge.innerText = mode === "thread" ? "Active Email Mode" : "Inbox Overview Mode";
      modeBadge.className = `chatbox-mode-badge ${mode === "thread" ? "mode-thread" : "mode-inbox"}`;
    }
    if (chatInput) {
      chatInput.placeholder = mode === "thread"
        ? "Ask about this email, or paste a link..."
        : "Ask about your inbox, filter view, or paste a link/SMS...";
    }

    if (quickPromptsList && lastRenderedChatMode !== mode) {
      lastRenderedChatMode = mode;
      const chips = mode === "thread" ? THREAD_MODE_CHIPS : INBOX_MODE_CHIPS;
      quickPromptsList.innerHTML = chips
        .map((c) => `<button type="button" class="prompt-chip" data-prompt="${escapeHtml(c.prompt)}">${escapeHtml(c.label)}</button>`)
        .join("");
      quickPromptsList.scrollLeft = 0;
      if (typeof widgetShadow._updateQuickPromptScrollBtns === "function") {
        setTimeout(widgetShadow._updateQuickPromptScrollBtns, 20);
      }
    }

    if (mode === "inbox") {
      const summaryEl = widgetShadow.getElementById("context-email-summary");
      const pillEl = widgetShadow.getElementById("context-status-pill");
      const threatDot = widgetShadow.getElementById("threat-indicator-dot");
      const scannedRows = Array.from(document.querySelectorAll("tr.zA[data-cipher-verdict]")).filter(
        (r) => r.getBoundingClientRect().height > 0
      );
      const phishCount = scannedRows.filter((r) => r.getAttribute("data-cipher-verdict") === "PHISHING").length;
      if (summaryEl) {
        summaryEl.innerText = scannedRows.length > 0
          ? `Inbox Overview · ${scannedRows.length} scanned (${phishCount} threat${phishCount === 1 ? "" : "s"})`
          : "Inbox Overview · Ready";
      }
      if (pillEl) {
        pillEl.innerText = phishCount > 0 ? `${phishCount} Phishing` : "Inbox Safe";
        pillEl.className = `context-status-pill ${phishCount > 0 ? "status-phish" : "status-safe"}`;
      }
      if (threatDot) {
        threatDot.style.display = phishCount > 0 ? "block" : "none";
      }
    } else if (currentActiveEmail && currentActiveEmail.analysis) {
      updateChatContextRibbon(currentActiveEmail.analysis);
    }
  }

  function executeChatUiAction(uiAction) {
    if (!uiAction || !uiAction.type || !uiAction.value) return;
    const type = String(uiAction.type).toUpperCase();
    const val = String(uiAction.value).trim();

    if (type === "FILTER") {
      const norm = val.toLowerCase();
      let filterKey = val;
      if (norm === "phishing" || norm === "threats" || norm === "threat") filterKey = "threats";
      else if (norm === "review" || norm === "uncertain") filterKey = "uncertain";
      else if (norm === "security" || norm === "security alert") filterKey = "Security Alert";
      else if (norm === "all") filterKey = "all";

      const bar = document.getElementById("cipher-filter-bar");
      let matchedBtn = null;
      if (bar) {
        bar.querySelectorAll(".cipher-filter-chip, .cf-chip[data-filter]").forEach((btn) => {
          const attr = (btn.getAttribute("data-filter") || "").toLowerCase();
          const txt = (btn.innerText || "").toLowerCase();
          if (attr === filterKey.toLowerCase() || txt.includes(norm)) {
            matchedBtn = btn;
          }
        });
      }
      if (matchedBtn) {
        matchedBtn.click();
        showToast(`Applied inbox filter: ${val}`);
      } else {
        applyCategoryFilter(filterKey);
        showToast(`Applied inbox filter: ${val}`);
      }
      return;
    }

    if (type === "ALLOWLIST") {
      const cleanEntry = val.toLowerCase();
      safeSendMessage({ type: "ADD_ALLOWLIST_ENTRY", payload: { entry: cleanEntry } }, () => {
        appendMessage(
          "assistant",
          `Trusted allowlist updated: added "${cleanEntry}". Future emails matching "${cleanEntry}" will be marked as Trusted Sender.`,
          "UI Action Applied"
        );
        showToast(`Added ${cleanEntry} to Trusted Senders`);
      });
    }
  }

  function sendUserMessage(question) {
    appendMessage("user", question, "You");

    const sendBtn = widgetShadow.getElementById("chat-send-btn");
    sendBtn.disabled = true;

    const thinkingRow = appendThinkingIndicator();
    const mode = isEmailThreadOpen() ? "thread" : "inbox";
    syncChatModeUI();
    const inboxContext = mode === "inbox" ? collectInboxContextSnapshot() : null;

    safeSendMessage(
      {
        type: "CHAT_QUERY",
        payload: {
          message: question,
          question: question,
          mode: mode,
          emailContext: mode === "thread" ? currentActiveEmail : null,
          inboxContext: inboxContext,
          history: chatHistory
        }
      },
      (response) => {
        if (thinkingRow && thinkingRow.parentNode) thinkingRow.remove();
        sendBtn.disabled = false;
        if (!isExtensionContextValid() || chrome.runtime.lastError || !response || !response.success) {
          appendMessage(
            "assistant",
            !isExtensionContextValid()
              ? "CIPHER was recently reloaded. Please refresh this Gmail tab (F5) to reconnect."
              : "Unable to connect to the backend AI engine. Ensure python uvicorn is running on port 8000.",
            "System Notice"
          );
          return;
        }

        const reply = response.data?.reply || "No response generated.";
        const source = response.data?.source;
        const metaLabel = response.data?.engine || (source === "gemini"
          ? "Gemini Security AI"
          : source === "offline"
            ? "Offline Engine (Gemini unavailable)"
            : "CIPHER Assistant");
        appendMessage("assistant", reply, metaLabel);
        chatHistory.push({ role: "user", text: question });
        chatHistory.push({ role: "model", text: reply });

        if (response.data && response.data.ui_action) {
          executeChatUiAction(response.data.ui_action);
        }
      }
    );
  }

  function appendThinkingIndicator() {
    const messagesContainer = widgetShadow.getElementById("chatbox-messages");
    if (!messagesContainer) return null;
    const row = document.createElement("div");
    row.className = "message-row assistant";
    row.innerHTML = `
      <div class="message-bubble is-thinking">Analyzing with CIPHER AI…</div>
      <div class="message-meta">Working</div>
    `;
    messagesContainer.appendChild(row);
    messagesContainer.scrollTop = messagesContainer.scrollHeight;
    return row;
  }

  function appendMessage(role, text, meta) {
    const messagesContainer = widgetShadow.getElementById("chatbox-messages");
    if (!messagesContainer) return;
    const row = document.createElement("div");
    row.className = `message-row ${role}`;
    row.innerHTML = `
      <div class="message-bubble">${escapeHtml(text)}</div>
      <div class="message-meta">${escapeHtml(meta)}</div>
    `;
    messagesContainer.appendChild(row);
    messagesContainer.scrollTop = messagesContainer.scrollHeight;
  }

  function escapeHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function resolveTheme(el) {
    if (userThemePreference === "dark" || userThemePreference === "light") {
      return userThemePreference;
    }
    return detectElementTheme(el);
  }

  function setUserThemePreference(nextTheme) {
    const resolved = nextTheme === "dark" ? "dark" : "light";
    userThemePreference = resolved;
    try {
      chrome.storage.local.set({ cipherUiTheme: resolved, cipherPopupTheme: resolved });
    } catch (_) {
      cacheHydrated = true;
    }
    applyThemeEverywhere();
  }

  function toggleUiTheme(referenceEl) {
    const current = (referenceEl && referenceEl.getAttribute && referenceEl.getAttribute("data-theme"))
      || userThemePreference
      || detectElementTheme(referenceEl || document.body);
    setUserThemePreference(current === "dark" ? "light" : "dark");
  }

  function applyThemeEverywhere() {
    syncShadowWidgetTheme();
    document.querySelectorAll(".cipher-banner").forEach((banner) => {
      const theme = resolveTheme(banner.parentElement || document.body);
      banner.setAttribute("data-theme", theme);
      banner.querySelectorAll("[data-toggle-theme]").forEach((btn) => {
        btn.title = theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode";
      });
    });
  }

  function syncShadowWidgetTheme() {
    if (!widgetShadow) return;
    const activeSurface =
      document.querySelector('div[role="main"] div.h7, div[role="main"] div.adn.ads') ||
      document.querySelector('div[role="main"] tr.zA') ||
      document.body;
    const theme = resolveTheme(activeSurface);
    ["chat-trigger-btn", "chatbox-window", "cipher-xai-modal", "feedback-modal-card", "phish-confirm-card", "cipher-toast"].forEach((id) => {
      const el = widgetShadow.getElementById(id);
      if (el) el.setAttribute("data-theme", theme);
    });
    const chatThemeBtn = widgetShadow.getElementById("chatbox-theme-btn");
    if (chatThemeBtn) {
      chatThemeBtn.title = theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode";
    }
  }

  function detectElementTheme(el) {
    try {
      let cur = el || document.body;
      for (let i = 0; i < 6 && cur && cur.nodeType === 1; i++) {
        const bg = getComputedStyle(cur).backgroundColor;
        const m = bg && bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
        if (m) {
          const alpha = m[4] !== undefined ? parseFloat(m[4]) : 1;
          if (alpha > 0.35) {
            const lum = 0.299 * Number(m[1]) + 0.587 * Number(m[2]) + 0.114 * Number(m[3]);
            return lum < 128 ? "dark" : "light";
          }
        }
        cur = cur.parentElement;
      }
      // Fallback for transparent image-backed themes (e.g. dark wood Gmail): check foreground text luminance
      const sampleEl = (el && el.querySelector && (el.querySelector("span.bog, span.zF, span.yP") || el)) || document.body;
      const fg = getComputedStyle(sampleEl).color;
      const fgm = fg && fg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
      if (fgm) {
        const fgLum = 0.299 * Number(fgm[1]) + 0.587 * Number(fgm[2]) + 0.114 * Number(fgm[3]);
        return fgLum > 155 ? "dark" : "light";
      }
    } catch (_) {
      cacheHydrated = true;
    }
    return "light";
  }

  function formatShortThreatLabel(subtype) {
    const s = (subtype || "").toLowerCase();
    if (s.includes("bec") || s.includes("executive")) return "BEC";
    if (s.includes("credential")) return "Credential";
    if (s.includes("invoice") || s.includes("payment")) return "Invoice";
    if (s.includes("link") || s.includes("attachment")) return "Bad Link";
    return "Phishing";
  }

  function formatShapFeatureName(raw) {
    const clean = String(raw || "").replace(/^"|"$/g, "").trim();
    if (!clean) return "";
    return clean
      .split("_")
      .map((w) => (w ? w.charAt(0).toUpperCase() + w.slice(1) : ""))
      .join(" ");
  }

  function highlightLimeTokens(rawText, limeDrivers) {
    const snippet = String(rawText || "").trim().slice(0, 650);
    if (!snippet) return "";
    const tokenMap = new Map();
    (limeDrivers || []).forEach((d) => {
      const word = String(d.feature || "").replace(/^"|"$/g, "").trim();
      if (word.length >= 2 && /^[a-zA-Z0-9'-]+$/.test(word)) {
        const isRisk = d.bar_type === "risk" || d.direction === "RISK_INCREASING" || d.importance > 0;
        tokenMap.set(word.toLowerCase(), isRisk ? "cx-hl-risk" : "cx-hl-safe");
      }
    });
    if (tokenMap.size === 0) return escapeHtml(snippet);

    const escaped = escapeHtml(snippet);
    const words = Array.from(tokenMap.keys())
      .sort((a, b) => b.length - a.length)
      .map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const rx = new RegExp(`\\b(${words.join("|")})\\b`, "gi");
    return escaped.replace(rx, (match) => {
      const cls = tokenMap.get(match.toLowerCase());
      return cls ? `<span class="${cls}">${match}</span>` : match;
    });
  }

  // =========================================================================
  // 2A. PHISHING OPEN-CONFIRMATION GATE (PRE-OPEN CLICK INTERCEPTOR)
  // =========================================================================
  function initPhishClickInterceptor() {
    document.addEventListener("click", handleInboxRowClick, true);
  }

  function extractRowDisplayMeta(row) {
    if (row && row._cipherMeta) return row._cipherMeta;
    const subjEl = getRowSubjectElement(row);
    const subject = subjEl ? subjEl.innerText.trim() : "";
    const emailEl = row && row.querySelector("div.yW span[email], span[email], [data-hovercard-id*='@']");
    const sender = emailEl ? (emailEl.getAttribute("email") || emailEl.getAttribute("data-hovercard-id") || "") : "";
    const nameEl = row && row.querySelector("div.yW span.zF, div.yW span.yP, span.zF, span.yP");
    const displayName = nameEl ? (nameEl.getAttribute("name") || nameEl.innerText.trim() || "") : "";
    const snippetEl = row && row.querySelector("span.y2");
    const snippet = snippetEl ? snippetEl.innerText.trim().replace(/^\s*[-–—]\s*/, "") : "";
    return { sender, displayName, subject, snippet };
  }

  function getPhishSessionKey(meta) {
    return `${(meta.sender || meta.displayName || "").trim().toLowerCase()}|${normalizeSubject(meta.subject || "")}`;
  }

  function handleInboxRowClick(e) {
    if (!e || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    const target = e.target;
    if (!target || !target.closest) return;

    const row = target.closest("tr.zA, tr.zE, tr.yO");
    if (!row) return;
    if (row.getAttribute("data-cipher-verdict") !== "PHISHING") return;

    // Allow programmatic re-click after the user confirmed "Open Anyway"
    if (row === bypassingPhishRow) {
      bypassingPhishRow = null;
      return;
    }

    // Do not block Gmail row selection checkboxes, star/importance toggles, or hover archive/delete/snooze icons
    if (target.closest('td.oZ-x3, td.apU, td.WA, td.PF, td.bq4, ul.bqY, [role="checkbox"], span.T-KT, div.oZ-jc, div.T-Jo, button')) {
      return;
    }

    const meta = extractRowDisplayMeta(row);
    const sessionKey = getPhishSessionKey(meta);
    if (sessionKey && approvedPhishSessionKeys.has(sessionKey)) {
      return;
    }

    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    openPhishConfirmModal(row, target, meta);
  }

  function openPhishConfirmModal(row, clickTarget, meta) {
    if (!widgetShadow || !row) return;
    const overlay = widgetShadow.getElementById("phish-confirm-overlay");
    if (!overlay) return;

    syncShadowWidgetTheme();

    const data = row._cipherData || {
      verdict: "PHISHING",
      p_phish: 0.75,
      threat_subtype: row.getAttribute("data-cipher-subtype") || "Phishing Detected",
      category: row.getAttribute("data-cipher-category") || "General",
      summary: "This email was flagged as a potential phishing threat."
    };

    const sessionKey = getPhishSessionKey(meta);
    pendingPhishOpen = { row, clickTarget, meta, data, sessionKey };

    const pPercent = Math.round((data.p_phish || 0) * 100);
    const subtype = data.threat_subtype || "Phishing Detected";
    const isFullScan = data.scan_depth === "full_gmail_api";

    const riskPill = widgetShadow.getElementById("cpc-risk-pill");
    const subtypePill = widgetShadow.getElementById("cpc-subtype-pill");
    const depthPill = widgetShadow.getElementById("cpc-depth-pill");
    const senderVal = widgetShadow.getElementById("cpc-sender-val");
    const subjectVal = widgetShadow.getElementById("cpc-subject-val");
    const reasonEl = widgetShadow.getElementById("cpc-reason-text");
    const signalsEl = widgetShadow.getElementById("cpc-signals-list");
    const rememberBox = widgetShadow.getElementById("cpc-remember-checkbox");
    const cancelBtn = widgetShadow.getElementById("cpc-cancel-btn");

    if (riskPill) riskPill.innerText = `${pPercent}% Risk`;
    if (subtypePill) subtypePill.innerText = subtype;
    if (depthPill) depthPill.innerText = isFullScan ? "Full Pre-Scan" : "Preview Scan";

    if (senderVal) {
      const formattedSender = (meta.displayName && meta.sender && meta.displayName.toLowerCase() !== meta.sender.toLowerCase())
        ? `${meta.displayName} <${meta.sender}>`
        : (meta.sender || meta.displayName || "Unknown sender");
      senderVal.innerText = formattedSender;
      senderVal.title = formattedSender;
    }

    if (subjectVal) {
      const subj = meta.subject || "(No subject)";
      subjectVal.innerText = subj;
      subjectVal.title = subj;
    }

    if (reasonEl) {
      const cleanSummary = String(data.summary || "This email triggered high-risk phishing indicators.")
        .replace(/^(?:[🚨⚠️✓]\s*)?(?:THREAT|CAUTION|SAFE|REVIEW)?\s*TL;DR:\s*/i, "")
        .trim();
      reasonEl.innerText = cleanSummary;
    }

    if (signalsEl) {
      const shapDrivers = (data.xai_layer && data.xai_layer.shap && data.xai_layer.shap.top_drivers) || [];
      const limeDrivers = (data.xai_layer && data.xai_layer.lime && data.xai_layer.lime.top_drivers) || [];
      const chips = [];

      shapDrivers
        .filter((d) => d.bar_type === "risk" || d.direction === "RISK_INCREASING" || d.importance > 0)
        .slice(0, 3)
        .forEach((d) => {
          const label = formatShapFeatureName(d.feature || d.label);
          if (label) chips.push(label);
        });

      limeDrivers
        .filter((d) => d.bar_type === "risk" || d.direction === "RISK_INCREASING" || d.importance > 0)
        .slice(0, Math.max(0, 4 - chips.length))
        .forEach((d) => {
          const word = String(d.feature || "").replace(/^"|"$/g, "").trim();
          if (word) chips.push(`Keyword: "${word}"`);
        });

      if (chips.length > 0) {
        signalsEl.innerHTML = chips.map((c) => `<span class="cpc-signal-chip">${escapeHtml(c)}</span>`).join("");
        signalsEl.style.display = "flex";
      } else {
        signalsEl.innerHTML = "";
        signalsEl.style.display = "none";
      }
    }

    if (rememberBox) rememberBox.checked = false;

    overlay.classList.add("is-open");

    // Focus the safe default action so pressing Enter keeps the user safe
    if (cancelBtn) {
      setTimeout(() => cancelBtn.focus(), 20);
    }
  }

  function handleConfirmOpenPhish() {
    if (!widgetShadow || !pendingPhishOpen) return;
    const { row, clickTarget, sessionKey } = pendingPhishOpen;
    const overlay = widgetShadow.getElementById("phish-confirm-overlay");
    const rememberBox = widgetShadow.getElementById("cpc-remember-checkbox");

    if (rememberBox && rememberBox.checked && sessionKey) {
      approvedPhishSessionKeys.add(sessionKey);
    }

    if (overlay) overlay.classList.remove("is-open");
    pendingPhishOpen = null;

    if (row && document.contains(row)) {
      bypassingPhishRow = row;
      const openTarget = (clickTarget && row.contains(clickTarget) && !clickTarget.closest(".cipher-row-badges"))
        ? clickTarget
        : (row.querySelector("td.a4W, div.y6, span.bog") || row);
      openTarget.click();
      setTimeout(() => {
        if (bypassingPhishRow === row) bypassingPhishRow = null;
      }, 500);
    }
  }

  function handleConfirmInspectXai() {
    if (!widgetShadow || !pendingPhishOpen) return;
    const { meta, data } = pendingPhishOpen;
    const overlay = widgetShadow.getElementById("phish-confirm-overlay");
    if (overlay) overlay.classList.remove("is-open");

    currentActiveEmail = {
      sender: meta.sender || "",
      displayName: meta.displayName || "",
      subject: meta.subject || "",
      body: meta.snippet || "",
      urls: [],
      analysis: data
    };
    updateChatContextRibbon(data);
    openDualXaiModal(data);
    pendingPhishOpen = null;
  }

  function handleConfirmMarkSafe() {
    if (!widgetShadow || !pendingPhishOpen) return;
    const { row, meta, data } = pendingPhishOpen;
    const overlay = widgetShadow.getElementById("phish-confirm-overlay");

    const payload = {
      email_hash: (meta.sender || "") + "::" + (meta.subject || ""),
      sender: meta.sender || "",
      subject: meta.subject || "",
      original_verdict: data.verdict || "PHISHING",
      original_category: data.category || "General",
      corrected_verdict: "BENIGN",
      corrected_category: data.category || "General",
      user_notes: "Marked safe from pre-open phishing confirmation popup"
    };

    safeSendMessage({ type: "SUBMIT_FEEDBACK", payload }, () => {
      const updatedData = {
        ...data,
        verdict: "BENIGN",
        threat_subtype: null,
        action_type: "FYI / Informational",
        p_phish: 0.05,
        is_uncertain: false,
        summary: `User Feedback Applied: Marked as Safe (${data.category || "General"}).`
      };

      if (row && document.contains(row)) {
        injectInboxRowBadge(row, getRowSubjectElement(row), updatedData);
      }
      syncMatchingInboxBadge(meta.subject, meta.sender, updatedData);

      if (overlay) overlay.classList.remove("is-open");
      pendingPhishOpen = null;
      showToast("Marked as Safe. You can now open this email freely.");
    });
  }

  // =========================================================================
  // 2. GMAIL DOM MUTATION OBSERVER & INGESTION (DEBOUNCED)
  // =========================================================================
  let currentCategoryFilter = "all";

  function getInboxTheme(referenceEl) {
    if (userThemePreference === "dark" || userThemePreference === "light") {
      return userThemePreference;
    }
    const now = Date.now();
    if (cachedInboxTheme && now - cachedInboxThemeTs < 2500) {
      return cachedInboxTheme;
    }
    cachedInboxTheme = detectElementTheme(referenceEl || document.body);
    cachedInboxThemeTs = now;
    return cachedInboxTheme;
  }

  function runFullScanPass() {
    if (!isExtensionContextValid()) {
      teardownOrphanedScript();
      return;
    }
    if (!cacheHydrated) return;
    ensureCategoryFilterBar();
    scanInboxRows();
    scanOpenThreads();
    syncChatModeUI();
  }

  function triggerNavigationRescan() {
    cachedInboxTheme = null;
    // Gmail's SPA view transitions restore cached tables or re-render row cells across several animation frames
    [0, 100, 300, 700].forEach((delay) => {
      setTimeout(runFullScanPass, delay);
    });
  }

  function isCipherInternalNode(node) {
    if (!node || node.nodeType !== 1) return false;
    if (
      node.id === "cipher-chat-root" ||
      node.id === "cipher-filter-bar" ||
      node.id === "cipher-link-tooltip" ||
      node.id === "cipher-intro-splash" ||
      (node.classList && (
        node.classList.contains("cipher-row-badges") ||
        node.classList.contains("cr-badge") ||
        node.classList.contains("cipher-banner") ||
        node.classList.contains("cipher-filter-bar") ||
        node.classList.contains("cipher-link-tooltip") ||
        node.classList.contains("cipher-intro-splash") ||
        node.classList.contains("cf-count")
      ))
    ) {
      return true;
    }
    return Boolean(
      node.closest &&
      node.closest(".cipher-row-badges, #cipher-filter-bar, .cipher-banner, #cipher-chat-root, #cipher-link-tooltip, #cipher-intro-splash")
    );
  }

  function initObserver() {
    domObserver = new MutationObserver((mutations) => {
      if (!isExtensionContextValid()) {
        teardownOrphanedScript();
        return;
      }
      // Ignore mutations caused solely by CIPHER's own badges, filter bar counts, or banners
      let hasExternalMutation = false;
      for (let i = 0; i < mutations.length; i++) {
        const m = mutations[i];
        if (isCipherInternalNode(m.target)) continue;
        let onlyCipherNodes = true;
        for (let j = 0; j < m.addedNodes.length; j++) {
          if (!isCipherInternalNode(m.addedNodes[j])) {
            onlyCipherNodes = false;
            break;
          }
        }
        if (onlyCipherNodes && m.addedNodes.length > 0) continue;
        hasExternalMutation = true;
        break;
      }
      if (!hasExternalMutation) return;

      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(runFullScanPass, 90);
    });

    domObserver.observe(document.body, {
      childList: true,
      subtree: true
    });

    window.addEventListener("hashchange", triggerNavigationRescan);
    window.addEventListener("popstate", triggerNavigationRescan);

    // Lightweight periodic check: if any visible inbox row is missing its badge, scan immediately
    periodicScanTimer = setInterval(() => {
      if (!isExtensionContextValid()) {
        teardownOrphanedScript();
        return;
      }
      if (!cacheHydrated) return;
      const unbadgedRow = document.querySelector("tr.zA:not([data-cipher-inbox-scanned])");
      if (unbadgedRow) {
        ensureCategoryFilterBar();
        scanInboxRows();
      }
    }, 900);

    if (cacheHydrated) {
      runFullScanPass();
    }
  }

  /**
   * Finds the nearest vertically scrollable Gmail container (e.g. div.Tm.aeJ)
   * so the sticky filter bar stays pinned to the top while scrolling down the inbox.
   */
  function findInboxScrollContainer(el) {
    let cur = el;
    while (cur && cur !== document.body && cur !== document.documentElement) {
      try {
        const oy = getComputedStyle(cur).overflowY;
        if ((oy === "auto" || oy === "scroll") && cur.clientHeight > 120) {
          return cur;
        }
      } catch (_) {}
      cur = cur.parentElement;
    }
    return null;
  }

  /**
   * DOM-Only Reversible Category Filter Bar (Sticky while scrolling inbox)
   */
  function ensureCategoryFilterBar() {
    const existingBar = document.getElementById("cipher-filter-bar");
    const hideFilterBar = () => {
      if (existingBar && !existingBar.classList.contains("is-hidden")) {
        existingBar.classList.add("is-hidden");
      }
    };

    // Never show the inbox filter bar on Gmail Settings or non-mail views
    const hash = (window.location.hash || "").toLowerCase();
    const isSettingsView =
      /^#settings(\/|$)/.test(hash) ||
      Boolean(document.querySelector("div.r4, table.r7"));
    if (isSettingsView) {
      hideFilterBar();
      return;
    }

    const mainViews = document.querySelectorAll('div[role="main"]');
    let activeMain = null;
    for (const view of mainViews) {
      if (view.getBoundingClientRect().height > 0) {
        activeMain = view;
        break;
      }
    }
    if (!activeMain && mainViews.length > 0) {
      activeMain = mainViews[mainViews.length - 1];
    }
    if (!activeMain) {
      hideFilterBar();
      return;
    }

    const hasVisibleInboxRows = Array.from(activeMain.querySelectorAll("tr.zA")).some(
      (r) => r.getBoundingClientRect().height > 0
    );
    const isThreadView = !hasVisibleInboxRows && Boolean(activeMain.querySelector("div.h7, div.adn.ads, div.a3s"));

    if (isThreadView || !hasVisibleInboxRows) {
      hideFilterBar();
      return;
    }

    const mailContainer = activeMain.querySelector('div.AO, div.UI, .BltHke, table.F.cf.zt');
    if (!mailContainer) {
      hideFilterBar();
      return;
    }

    const scrollContainer = findInboxScrollContainer(activeMain);
    const mountHost = scrollContainer || activeMain;

    const firstRow = activeMain.querySelector("tr.zA");
    const inboxTheme = getInboxTheme(firstRow || activeMain);

    if (existingBar) {
      if (existingBar.classList.contains("is-hidden")) {
        existingBar.classList.remove("is-hidden");
      }
      if (existingBar.getAttribute("data-theme") !== inboxTheme) {
        existingBar.setAttribute("data-theme", inboxTheme);
      }
      // Keep the filter bar mounted as the first child of the active scroll container so position: sticky always works
      if (existingBar.parentNode !== mountHost || mountHost.firstChild !== existingBar) {
        mountHost.insertBefore(existingBar, mountHost.firstChild);
      }
      return;
    }

    const bar = document.createElement("div");
    bar.id = "cipher-filter-bar";
    bar.className = "cipher-filter-bar";
    bar.setAttribute("data-theme", inboxTheme);
    bar.setAttribute("role", "toolbar");
    bar.setAttribute("aria-label", "CIPHER Email Filters");
    bar.innerHTML = `
      <div class="cf-brand">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#0284c7" stroke-width="2.2">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        </svg>
        CIPHER
      </div>
      <div class="cf-chips">
        <button type="button" class="cf-chip cipher-filter-chip is-active" data-filter="all">All <span class="cf-count"></span></button>
        <button type="button" class="cf-chip cipher-filter-chip cf-chip--danger" data-filter="threats">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
            <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
          Phishing <span class="cf-count"></span>
        </button>
        <button type="button" class="cf-chip cipher-filter-chip" data-filter="uncertain">Review <span class="cf-count"></span></button>
        <button type="button" class="cf-chip cipher-filter-chip" data-filter="Work">Work <span class="cf-count"></span></button>
        <button type="button" class="cf-chip cipher-filter-chip" data-filter="Finance">Finance <span class="cf-count"></span></button>
        <button type="button" class="cf-chip cipher-filter-chip" data-filter="Security Alert">Security <span class="cf-count"></span></button>
        <button type="button" class="cf-chip cipher-filter-chip" data-filter="Receipts">Receipts <span class="cf-count"></span></button>
        <button type="button" class="cf-chip cipher-filter-chip" data-filter="Newsletters">Newsletters <span class="cf-count"></span></button>
      </div>
    `;

    bar.querySelectorAll(".cf-chip[data-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const f = btn.getAttribute("data-filter");
        applyCategoryFilter(f);
      });
    });

    mountHost.insertBefore(bar, mountHost.firstChild);
  }

  function updateFilterBarCounts() {
    const bar = document.getElementById("cipher-filter-bar");
    if (!bar) return;
    const rows = Array.from(document.querySelectorAll("tr.zA[data-cipher-verdict]"));
    bar.querySelectorAll(".cf-chip").forEach((btn) => {
      const f = btn.getAttribute("data-filter");
      const countEl = btn.querySelector(".cf-count");
      if (!countEl) return;
      let count = 0;
      if (f === "all") {
        count = rows.length;
      } else if (f === "threats") {
        count = rows.filter((r) => r.getAttribute("data-cipher-verdict") === "PHISHING").length;
      } else if (f === "uncertain") {
        count = rows.filter((r) => r.getAttribute("data-cipher-uncertain") === "true").length;
      } else {
        const needle = f.toLowerCase();
        count = rows.filter((r) => (r.getAttribute("data-cipher-category") || "").toLowerCase().includes(needle)).length;
      }
      const nextText = count > 0 ? String(count) : "";
      if (countEl.innerText !== nextText) {
        countEl.innerText = nextText;
      }
    });
  }

  function applyCategoryFilter(filterKey) {
    currentCategoryFilter = filterKey;
    const bar = document.getElementById("cipher-filter-bar");
    if (bar) {
      bar.querySelectorAll(".cf-chip").forEach((btn) => {
        btn.classList.toggle("is-active", btn.getAttribute("data-filter") === filterKey);
      });
    }

    const rows = document.querySelectorAll("tr.zA");
    rows.forEach((row) => {
      const verdict = row.getAttribute("data-cipher-verdict") || "";
      const cat = row.getAttribute("data-cipher-category") || "";
      const isUncertain = row.getAttribute("data-cipher-uncertain") === "true";

      let visible = true;
      if (filterKey === "all") {
        visible = true;
      } else if (filterKey === "threats") {
        visible = (verdict === "PHISHING");
      } else if (filterKey === "uncertain") {
        visible = isUncertain;
      } else {
        visible = cat.toLowerCase().includes(filterKey.toLowerCase());
      }

      if (visible) {
        row.classList.remove("cipher-row-dimmed");
      } else {
        row.classList.add("cipher-row-dimmed");
      }
    });
  }

  /**
   * Resolves the visible subject wrapper (<span class="bog">) inside a Gmail inbox row (<tr class="zA">)
   * for BOTH unread (tr.zA.zE) and read (tr.zA.yO) emails.
   * Avoids matching hidden screen-reader <div class="afn"><span class="bqe"> elements that exist on unread rows.
   */
  function getRowSubjectElement(row) {
    if (!row) return null;
    return (
      row.querySelector("div.y6 span.bog") ||
      row.querySelector("td.a4W span.bog") ||
      row.querySelector("span.bog") ||
      row.querySelector("div.y6 span.bqe") ||
      row.querySelector("div.y6 > span:not(.cipher-row-badges)")
    );
  }

  /**
   * Pre-open inbox row inspection (scans both UNREAD tr.zA.zE and READ tr.zA.yO emails)
   */
  function scanInboxRows() {
    const rows = document.querySelectorAll("tr.zA, tr.zE, tr.yO");
    const activeAccount = detectActiveGmailAccount();

    rows.forEach((row) => {
      const subjectEl = getRowSubjectElement(row);
      const liveAnchor = resolveRowBadgeAnchor(row, subjectEl);
      const targetContainer = liveAnchor ? liveAnchor.parentNode : row.querySelector("div.y6");

      // Extract sender: search visible sender container (.yW) first, then email attributes, hovercards, span.yP, span.zF
      const emailEl = row.querySelector("div.yW span.zF[email], div.yW span.yP[email], div.yW span[email], span.zF[email], span.yP[email], span[email], [data-hovercard-id*='@'], [email*='@']");
      let sender = emailEl ? (emailEl.getAttribute("email") || emailEl.getAttribute("data-hovercard-id") || "") : "";

      const nameEl = row.querySelector("div.yW span.zF, div.yW span.yP, span.bA4 span, span.zF, span.yP, span[name]");
      let displayName = nameEl ? (nameEl.getAttribute("name") || nameEl.innerText.trim() || "") : "";
      if (!sender && nameEl && nameEl.getAttribute("email")) {
        sender = nameEl.getAttribute("email");
      }
      if (!sender) {
        const titleEl = row.querySelector("[title*='@']");
        if (titleEl) {
          const m = (titleEl.getAttribute("title") || "").match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
          if (m) sender = m[0];
        }
      }
      if (!sender && displayName.includes("@")) {
        sender = displayName;
      }

      const subject = subjectEl ? subjectEl.innerText.trim() : "";

      const snippetEl = row.querySelector("span.y2");
      const rawSnippet = snippetEl ? snippetEl.innerText.trim() : "";
      let snippet = rawSnippet.replace(/^\s*[-–—]\s*/, "");

      // Include any visible attachment chip filenames on unread/read rows (e.g. invoice.pdf.exe, statement.zip)
      const attachNames = [];
      row.querySelectorAll("div.brd span.brc, span.brc[title]").forEach((chip) => {
        const fname = (chip.getAttribute("title") || chip.innerText || "").trim();
        if (fname) attachNames.push(fname);
      });
      if (attachNames.length > 0) {
        snippet = `${snippet} ${attachNames.join(" ")}`.trim();
      }

      if (!subject && !sender && !snippet) return;

      // Save row metadata so the phishing confirmation gate has exact sender/subject/snippet in 0ms
      row._cipherMeta = { sender, displayName, subject, snippet };

      // Extract true originator if snippet contains a forwarded header
      const fwdMatch = snippet.match(/(?:from|sender):\s*([^<>\n]+)?<([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>/i) ||
                       snippet.match(/(?:from|sender):\s*([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
      if (fwdMatch) {
        const fwdSender = fwdMatch[2] || fwdMatch[1];
        if (fwdSender && (!sender || !sender.includes("@") || sender.toLowerCase().includes("me"))) {
          sender = fwdSender;
        }
        if (fwdMatch[1] && (!displayName || displayName.toLowerCase().includes("me") || displayName.includes(","))) {
          displayName = fwdMatch[1].trim();
        }
      }

      const badgeGroup = (targetContainer && targetContainer.querySelector(".cipher-row-badges")) || row.querySelector(".cipher-row-badges");
      const hasResolvedBadges = Boolean(badgeGroup && badgeGroup.querySelector(".cr-badge"));

      // Priority 1: Always prefer verified full-thread (post-scan) results so inbox badge matches opened email
      const verifiedData = getVerifiedThreadData(sender, subject);
      if (verifiedData && subjectEl) {
        injectInboxRowBadge(row, subjectEl, verifiedData);
        return;
      }

      // Skip if resolved badges are already mounted
      if (hasResolvedBadges) return;

      // Priority 2: If this row DOM element already holds its scan result (e.g. Gmail re-rendered cells on Back navigation)
      if (row._cipherData && subjectEl) {
        injectInboxRowBadge(row, subjectEl, row._cipherData);
        return;
      }

      const rowKey = computeRowKey(sender, displayName, subject, snippet);

      // Priority 3: Instant restore from rowAnalysisCache (prescan cache)
      if (rowKey && rowAnalysisCache[rowKey]) {
        injectInboxRowBadge(row, subjectEl, rowAnalysisCache[rowKey]);
        return;
      }

      // Avoid firing duplicate in-flight requests for the same row while waiting for backend
      const pendingTs = Number(row.getAttribute("data-cipher-pending-ts") || 0);
      if (pendingTs && Date.now() - pendingTs < 15000) return;
      row.setAttribute("data-cipher-pending-ts", String(Date.now()));

      // Extract any URLs or domains embedded in snippet or subject
      const rawText = `${subject} ${snippet}`;
      const foundUrls = rawText.match(/https?:\/\/[^\s<>"]+|www\.[^\s<>"]+|[a-zA-Z0-9-]+\.(?:xyz|top|ru|tk|ml|ga|cf|gq|icu|work|loan|click|support|cc|cn)[^\s<>"]*/gi) || [];
      const extractedLinks = foundUrls.map((u) => ({ href: u.startsWith("http") ? u : "http://" + u, text: u }));

      // Extract explicit Reply-To header only if literally labeled in snippet (never treat arbitrary mentioned emails as reply_to)
      let replyTo = "";
      const replyMatch = snippet.match(/reply-to:\s*<([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>/i) ||
                         snippet.match(/reply-to:\s*([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
      if (replyMatch) {
        replyTo = replyMatch[1];
      }

      // Extract Gmail legacy thread/message IDs from inbox row for optional full read-only Gmail API pre-scan
      const msgIdEl = row.querySelector("[data-legacy-last-message-id], [data-legacy-message-id]");
      const threadIdEl = row.querySelector("[data-legacy-thread-id]");
      const gmailMessageId = (msgIdEl && (msgIdEl.getAttribute("data-legacy-last-message-id") || msgIdEl.getAttribute("data-legacy-message-id"))) || row.getAttribute("data-legacy-last-message-id") || "";
      const gmailThreadId = (threadIdEl && threadIdEl.getAttribute("data-legacy-thread-id")) || row.getAttribute("data-legacy-thread-id") || "";

      const payload = {
        subject,
        sender,
        reply_to: replyTo,
        display_name: displayName,
        body: snippet,
        urls: extractedLinks,
        gmail_message_id: gmailMessageId,
        gmail_thread_id: gmailThreadId,
        account_email: activeAccount
      };

      safeSendMessage({ type: "ANALYZE_EMAIL", payload, isPreview: true }, (resp) => {
        row.removeAttribute("data-cipher-pending-ts");
        if (!isExtensionContextValid() || chrome.runtime.lastError || !resp || !resp.success) return;
        // If a full-thread verification finished while this preview was in flight, keep the verified full-thread result
        const latestVerified = getVerifiedThreadData(sender, subject);
        const finalData = latestVerified || resp.data;
        if (rowKey) {
          rowAnalysisCache[rowKey] = finalData;
          persistRowCache();
        }
        injectInboxRowBadge(row, getRowSubjectElement(row), finalData);
      });
    });
  }

  function resolveRowBadgeAnchor(row, anchorEl) {
    let liveAnchor = (anchorEl && row.contains(anchorEl) && !anchorEl.closest(".afn") && anchorEl.tagName !== "TD" && anchorEl.parentNode !== row)
      ? anchorEl
      : getRowSubjectElement(row);
    if (liveAnchor && liveAnchor.parentNode && liveAnchor.parentNode.classList && liveAnchor.parentNode.classList.contains("bog")) {
      liveAnchor = liveAnchor.parentNode;
    }
    if (!liveAnchor || !liveAnchor.parentNode || liveAnchor.parentNode === row) return null;
    return liveAnchor;
  }

  function injectInboxRowBadge(row, anchorEl, data) {
    if (!row || !data) return;

    const liveAnchor = resolveRowBadgeAnchor(row, anchorEl);
    if (!liveAnchor) return;

    const isPhish = data.verdict === "PHISHING";
    const isUncertain = data.is_uncertain;
    const pPercent = Math.round(data.p_phish * 100);
    const catName = data.category || "General";
    const depthNote = data.scan_depth === "full_gmail_api" ? " [Full Unread Pre-Scan]" : "";
    const statusClass = isPhish ? "cr-badge--phish" : (isUncertain || pPercent > 25 ? "cr-badge--review" : "cr-badge--safe");
    const statusText = isPhish
      ? `${formatShortThreatLabel(data.threat_subtype)} · ${pPercent}%`
      : (isUncertain || pPercent > 25 ? `Review · ${pPercent}%` : "Safe");
    const statusTitle = isPhish
      ? `${data.threat_subtype || "Phishing"} — ${pPercent}% Risk${depthNote}`
      : (isUncertain || pPercent > 25
        ? `Review Recommended — ${pPercent}% Risk${depthNote}`
        : `Verified Safe — ${pPercent}% Risk${depthNote}`);
    const rowTheme = getInboxTheme(row);
    const badgeSig = `${statusClass}|${statusText}|${catName}|${rowTheme}`;

    // Save result directly on the row element + DOM attributes so re-renders restore in 0ms
    row._cipherData = data;
    if (row.getAttribute(PROCESSED_INBOX_ATTR) !== "true") {
      row.setAttribute(PROCESSED_INBOX_ATTR, "true");
    }
    if (row.hasAttribute("data-cipher-pending-ts")) {
      row.removeAttribute("data-cipher-pending-ts");
    }

    const targetContainer = liveAnchor.parentNode;

    // Remove any badges previously placed outside the visible subject container
    row.querySelectorAll(".cipher-row-badges").forEach((el) => {
      if (el.parentNode !== targetContainer) {
        el.remove();
      }
    });

    let group = targetContainer.querySelector(".cipher-row-badges");
    if (group && group.getAttribute("data-cipher-sig") === badgeSig) {
      return;
    }

    if (row.getAttribute("data-cipher-category") !== catName) {
      row.setAttribute("data-cipher-category", catName);
    }
    if (row.getAttribute("data-cipher-verdict") !== (data.verdict || "BENIGN")) {
      row.setAttribute("data-cipher-verdict", data.verdict || "BENIGN");
    }
    if (row.getAttribute("data-cipher-uncertain") !== (isUncertain ? "true" : "false")) {
      row.setAttribute("data-cipher-uncertain", isUncertain ? "true" : "false");
    }
    if (row.getAttribute("data-cipher-subtype") !== (data.threat_subtype || "")) {
      row.setAttribute("data-cipher-subtype", data.threat_subtype || "");
    }
    const riskAttr = Number(data.p_phish || 0).toFixed(4);
    if (row.getAttribute("data-cipher-risk") !== riskAttr) {
      row.setAttribute("data-cipher-risk", riskAttr);
    }

    if (!group) {
      group = document.createElement("span");
      group.className = "cipher-row-badges";
      targetContainer.insertBefore(group, liveAnchor);
    }
    group.setAttribute("data-theme", rowTheme);
    group.setAttribute("data-cipher-sig", badgeSig);

    group.innerHTML = `
      <span class="cr-badge ${statusClass}" title="${escapeHtml(statusTitle)}">${escapeHtml(statusText)}</span>
      <span class="cr-badge cr-badge--cat" title="Category: ${escapeHtml(catName)} | Action: ${escapeHtml(data.action_type || "FYI")}">${escapeHtml(catName)}</span>
    `;

    updateFilterBarCounts();

    // Re-apply active category filter to row
    if (currentCategoryFilter !== "all") {
      let visible = true;
      if (currentCategoryFilter === "threats") visible = isPhish;
      else if (currentCategoryFilter === "uncertain") visible = isUncertain;
      else visible = catName.toLowerCase().includes(currentCategoryFilter.toLowerCase());

      row.classList.toggle("cipher-row-dimmed", !visible);
    }
  }

  /**
   * Synchronizes the pre-open row badge and row cache when a thread is opened and verified (or corrected by user feedback).
   */
  function syncMatchingInboxBadge(subject, sender, data) {
    if (!subject || !data) return;
    const normSubj = normalizeSubject(subject);
    if (!normSubj) return;

    const keys = computeThreadKeys(sender, subject);
    keys.forEach((k) => {
      verifiedThreadCache[k] = data;
    });

    const normSender = (sender || "").trim().toLowerCase();

    // Update matching prescan row cache entries (matching sender when present + subject)
    let rowCacheUpdated = false;
    Object.keys(rowAnalysisCache).forEach((rk) => {
      const parts = rk.split("|");
      const rkSender = parts[0] || "";
      const rkSubj = parts[1] || "";
      const senderMatches = !normSender || !rkSender || rkSender === normSender;
      if (parts.length >= 2 && rkSubj === normSubj && senderMatches) {
        rowAnalysisCache[rk] = data;
        rowCacheUpdated = true;
      }
    });
    if (rowCacheUpdated) {
      persistRowCache();
    }

    document.querySelectorAll("tr.zA, tr.zE, tr.yO").forEach((row) => {
      const subjEl = getRowSubjectElement(row);
      if (!subjEl || normalizeSubject(subjEl.innerText) !== normSubj) return;
      if (normSender && row._cipherMeta && row._cipherMeta.sender) {
        if (row._cipherMeta.sender.trim().toLowerCase() !== normSender) return;
      }
      injectInboxRowBadge(row, subjEl, data);
    });
  }

  /**
   * Extracts an explicit Reply-To header from Gmail's message details table (if expanded)
   * without mistakenly matching To/Cc recipient chips (span.g2).
   */
  function extractExplicitReplyTo(container) {
    let replyTo = "";
    const headerRows = container.querySelectorAll("table.ajC tr, .ajv tr");
    for (const tr of headerRows) {
      const rowText = (tr.innerText || "").trim();
      if (/^reply-to\s*:/i.test(rowText)) {
        const addrEl = tr.querySelector("[email]");
        if (addrEl && addrEl.getAttribute("email")) {
          replyTo = addrEl.getAttribute("email").trim();
          break;
        }
        const m = rowText.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
        if (m) {
          replyTo = m[0];
          break;
        }
      }
    }
    return replyTo;
  }

  function getBannerMountTarget(container) {
    if (!container) return null;
    // Gmail lays out div.adn.ads as a horizontal flex row (avatar .aju + content .gs).
    // Mounting inside .gs keeps the reply banner full-width instead of stretching vertically beside the avatar.
    if (container.matches && container.matches("div.adn.ads")) {
      return container.querySelector(":scope > .gs") || container;
    }
    return container;
  }

  /**
   * Open thread inspection & active context tracking.
   * Renders 1 clean full-width banner per distinct message/reply (div.h7), avoiding duplicate
   * nested banners on the same email while still scanning every actual reply in a conversation.
   */
  function scanOpenThreads() {
    let candidates = Array.from(document.querySelectorAll('div[role="main"] div.h7'));
    if (candidates.length === 0) {
      candidates = Array.from(document.querySelectorAll('div[role="main"] div.adn.ads'));
    }

    const containers = candidates.filter(
      (el) =>
        el.getBoundingClientRect().height > 0 &&
        !candidates.some((other) => other !== el && other.contains(el))
    );

    containers.forEach((container) => {
      const mountTarget = getBannerMountTarget(container);
      const hasBanner = mountTarget && Array.from(mountTarget.children).some(
        (el) => el.classList && el.classList.contains("cipher-banner")
      );
      if (hasBanner) return;

      if (container._cipherThreadData) {
        injectThreadBanner(container, container._cipherThreadData);
        return;
      }

      if (container.getAttribute(PROCESSED_THREAD_ATTR) === "pending") return;

      const bodyEl = container.querySelector('div.a3s.aiL, div.a3s, div.ii.gt div[dir="ltr"]');
      if (!bodyEl) return;

      container.setAttribute(PROCESSED_THREAD_ATTR, "pending");

      const messageScope = container;

      const subjectEl = document.querySelector('h2.hP, h2[data-thread-perm-id], .ha h2');
      const subject = subjectEl ? subjectEl.innerText.trim() : "";

      const senderEl = messageScope.querySelector("span.gD[email], span.gD, .gE span[email], h3.iw span[email]");
      const sender = senderEl ? (senderEl.getAttribute("email") || senderEl.innerText.trim()) : "";
      const displayName = senderEl ? (senderEl.getAttribute("name") || senderEl.innerText.trim()) : "";

      // Only extract a real Reply-To header (never grab recipient <span class="g2" email="...">!)
      const replyTo = extractExplicitReplyTo(messageScope);

      const links = [];
      const seenHrefs = new Set();
      bodyEl.querySelectorAll("a[href]").forEach((a) => {
        const href = (a.getAttribute("href") || "").trim();
        if (
          !href ||
          href.startsWith("mailto:") ||
          href.startsWith("javascript:") ||
          href.startsWith("tel:") ||
          href.startsWith("#") ||
          href.includes("mail.google.com/")
        ) {
          return;
        }
        if (seenHrefs.has(href)) return;
        seenHrefs.add(href);
        links.push({ href: href, text: a.innerText.trim() || href });
      });

      const openMsgIdEl = messageScope.closest("[data-legacy-message-id]") || messageScope.querySelector("[data-legacy-message-id]");
      const openThreadIdEl = document.querySelector("[data-legacy-thread-id]");
      const openGmailMessageId = (openMsgIdEl && openMsgIdEl.getAttribute("data-legacy-message-id")) || "";
      const openGmailThreadId = (openThreadIdEl && openThreadIdEl.getAttribute("data-legacy-thread-id")) || "";

      const payload = {
        subject,
        sender,
        reply_to: replyTo,
        display_name: displayName,
        body: bodyEl.innerText || "",
        urls: links,
        gmail_message_id: openGmailMessageId,
        gmail_thread_id: openGmailThreadId,
        account_email: detectActiveGmailAccount()
      };

      safeSendMessage({ type: "ANALYZE_EMAIL", payload, isPreview: false }, (resp) => {
        if (!isExtensionContextValid() || chrome.runtime.lastError || !resp || !resp.success) {
          container.removeAttribute(PROCESSED_THREAD_ATTR);
          return;
        }

        container._cipherThreadData = resp.data;
        container.setAttribute(PROCESSED_THREAD_ATTR, "true");

        currentActiveEmail = {
          sender,
          displayName,
          subject,
          body: bodyEl.innerText || "",
          urls: links,
          analysis: resp.data
        };

        // In-thread alert banner
        injectThreadBanner(container, resp.data);

        // Update floating widget ribbon
        updateChatContextRibbon(resp.data);

        // Synchronize inbox row badge with the verified in-thread verdict
        syncMatchingInboxBadge(subject, sender, resp.data);
      });
    });
  }

  // =========================================================================
  // 3. HIGH-IMPACT GMAIL UI SECURITY UPGRADES
  //    1) Auto-Disarm Links (Safe Reading Mode)
  //    2) Visual Typosquatting Diff
  //    3) Hover-to-Inspect Link Tooltip (#cipher-link-tooltip)
  // =========================================================================
  const SHORTENER_HOSTS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "goo.gl", "ow.ly", "buff.ly", "cutt.ly", "shorturl.at"
  ]);

  const BRAND_OFFICIAL_DOMAINS = {
    google: "google.com",
    microsoft: "microsoft.com",
    apple: "apple.com",
    paypal: "paypal.com",
    amazon: "amazon.com",
    netflix: "netflix.com",
    "bank of america": "bankofamerica.com",
    chase: "chase.com",
    "wells fargo": "wellsfargo.com",
    citibank: "citi.com",
    dhl: "dhl.com",
    fedex: "fedex.com",
    ups: "ups.com",
    dropbox: "dropbox.com",
    meta: "meta.com",
    facebook: "facebook.com",
    instagram: "instagram.com",
    linkedin: "linkedin.com",
    cnn: "cnn.com",
    bbc: "bbc.com",
    yahoo: "yahoo.com",
    ebay: "ebay.com",
    walmart: "walmart.com",
    twitter: "x.com"
  };

  function getThreadEmailBodies(container) {
    if (!container) return [];
    const bodies = Array.from(container.querySelectorAll("div.ii.gt"));
    if (bodies.length > 0) return bodies;
    const fallback = container.querySelector("div.a3s.aiL, div.a3s");
    return fallback ? [fallback] : [];
  }

  function isInspectableLinkHref(href) {
    const h = (href || "").trim().toLowerCase();
    return Boolean(
      h &&
      !h.startsWith("mailto:") &&
      !h.startsWith("javascript:") &&
      !h.startsWith("tel:") &&
      !h.startsWith("#") &&
      !h.includes("mail.google.com/")
    );
  }

  /**
   * UI Upgrade 1: Auto-Disarm Links (Safe Reading Mode) for PHISHING threads
   */
  function setThreadLinksDisarmed(container, shouldDisarm) {
    if (!container) return 0;
    const bodies = getThreadEmailBodies(container);
    let count = 0;

    bodies.forEach((body) => {
      const anchors = body.querySelectorAll("a[href], a[data-cipher-orig-href]");
      anchors.forEach((a) => {
        if (shouldDisarm) {
          const origHref = a.getAttribute("data-cipher-orig-href") || a.getAttribute("href") || "";
          if (!isInspectableLinkHref(origHref)) return;
          if (!a.hasAttribute("data-cipher-orig-href")) {
            a.setAttribute("data-cipher-orig-href", origHref);
          }
          a.removeAttribute("href");
          a.classList.add("cipher-link-disarmed");
          a.style.pointerEvents = "none";
          a.style.opacity = "0.55";
          a.style.textDecoration = "line-through";
          count += 1;
        } else {
          const origHref = a.getAttribute("data-cipher-orig-href");
          if (origHref) {
            a.setAttribute("href", origHref);
          }
          a.classList.remove("cipher-link-disarmed");
          a.style.pointerEvents = "";
          a.style.opacity = "";
          a.style.textDecoration = "";
          count += 1;
        }
      });
    });

    container._cipherLinksDisarmed = Boolean(shouldDisarm);
    return count;
  }

  /**
   * UI Upgrade 2: Character-by-character Visual Typosquatting Diff
   */
  function renderDomainCharDiff(actualDomain, expectedDomain) {
    const actual = String(actualDomain || "").toLowerCase();
    const expected = String(expectedDomain || "").toLowerCase();
    if (!actual || !expected) return escapeHtml(actual);

    // Compute LCS alignment between actual and expected domain characters
    const n = actual.length;
    const m = expected.length;
    const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        if (actual[i] === expected[j]) {
          dp[i][j] = 1 + dp[i + 1][j + 1];
        } else {
          dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
        }
      }
    }

    const matchedActualIdx = new Set();
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (actual[i] === expected[j]) {
        matchedActualIdx.add(i);
        i += 1;
        j += 1;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        i += 1;
      } else {
        j += 1;
      }
    }

    let out = "";
    let badRun = "";
    const flushBad = () => {
      if (badRun) {
        out += `<span class="cb-diff-bad">${escapeHtml(badRun)}</span>`;
        badRun = "";
      }
    };
    for (let k = 0; k < n; k++) {
      if (matchedActualIdx.has(k)) {
        flushBad();
        out += `<span class="cb-diff-ok">${escapeHtml(actual[k])}</span>`;
      } else {
        badRun += actual[k];
      }
    }
    flushBad();
    return out;
  }

  function buildTyposquatDiffMarkup(data) {
    const sig = (data && data.sender_signals) || {};
    const senderDomain = String(sig.sender_domain || "").trim().toLowerCase();
    if (!senderDomain) return "";

    let expectedDomain = String(sig.expected_domain || "").trim().toLowerCase();
    if (!expectedDomain && sig.claimed_brand) {
      const brandKey = String(sig.claimed_brand).toLowerCase();
      expectedDomain = BRAND_OFFICIAL_DOMAINS[brandKey] || "";
    }

    const isSpoofOrTypo = Boolean(sig.is_brand_spoof || sig.is_typosquat);
    if (!isSpoofOrTypo || !expectedDomain) return "";
    if (senderDomain === expectedDomain || senderDomain.endsWith("." + expectedDomain)) return "";

    const diffHtml = renderDomainCharDiff(senderDomain, expectedDomain);
    return `
      <div class="cb-typosquat-diff" role="note" aria-label="Domain typosquatting comparison">
        <span class="cb-diff-label">Lookalike Domain Diff:</span>
        <code class="cb-diff-actual">${diffHtml}</code>
        <span class="cb-diff-vs">vs.</span>
        <span class="cb-diff-expected">Expected: <strong>${escapeHtml(expectedDomain)}</strong></span>
      </div>
    `;
  }

  /**
   * UI Upgrade 3: Hover-to-Inspect Link Tooltip (#cipher-link-tooltip)
   */
  function extractUrlHostname(rawUrl) {
    try {
      const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `http://${rawUrl}`;
      return new URL(normalized).hostname.toLowerCase().replace(/^www\./, "");
    } catch (_) {
      return "";
    }
  }

  function getSimpleRootDomain(host) {
    const parts = String(host || "").toLowerCase().split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    return parts.slice(-2).join(".");
  }

  function ensureLinkTooltipEl() {
    let tip = document.getElementById("cipher-link-tooltip");
    if (!tip) {
      tip = document.createElement("div");
      tip.id = "cipher-link-tooltip";
      tip.className = "cipher-link-tooltip";
      tip.setAttribute("role", "tooltip");
      document.body.appendChild(tip);
    }
    return tip;
  }

  function hideLinkTooltip() {
    const tip = document.getElementById("cipher-link-tooltip");
    if (tip) tip.classList.remove("is-visible");
  }

  function showLinkTooltipForAnchor(anchor, clientX, clientY) {
    if (!anchor) return;
    const rawHref = (anchor.getAttribute("data-cipher-orig-href") || anchor.getAttribute("href") || "").trim();
    if (!isInspectableLinkHref(rawHref)) return;

    const tip = ensureLinkTooltipEl();
    const isDisarmed = anchor.classList.contains("cipher-link-disarmed") || !anchor.hasAttribute("href");
    const destHost = extractUrlHostname(rawHref);
    const destRoot = getSimpleRootDomain(destHost);

    // Check URL shortener
    let isShortener = false;
    for (const sh of SHORTENER_HOSTS) {
      if (destHost === sh || destHost.endsWith("." + sh)) {
        isShortener = true;
        break;
      }
    }

    // Check visible anchor text domain mismatch
    const visibleText = (anchor.innerText || "").trim();
    let mismatchHost = "";
    const domMatch = visibleText.match(/(?:https?:\/\/)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)/);
    if (domMatch && domMatch[1]) {
      const claimedHost = domMatch[1].toLowerCase().replace(/^www\./, "");
      const claimedRoot = getSimpleRootDomain(claimedHost);
      if (claimedRoot && destRoot && claimedRoot !== destRoot && !claimedHost.endsWith("." + destRoot)) {
        mismatchHost = claimedHost;
      }
    }

    const warnings = [];
    if (mismatchHost) {
      warnings.push(`<div class="clt-warn clt-warn--danger">⚠️ Domain Mismatch: Text shows "${escapeHtml(mismatchHost)}" but routes to "${escapeHtml(destHost || rawHref)}"</div>`);
    }
    if (isShortener) {
      warnings.push(`<div class="clt-warn clt-warn--shortener">⚡ URL Shortener (${escapeHtml(destHost)}): Hides true final destination</div>`);
    }

    const truncatedUrl = rawHref.length > 130 ? `${rawHref.slice(0, 127)}...` : rawHref;
    tip.innerHTML = `
      <div class="clt-header">
        <span class="clt-title">CIPHER Link Inspector</span>
        ${isDisarmed ? '<span class="clt-pill-disarmed">🔒 Disarmed</span>' : ""}
      </div>
      <div class="clt-url">${escapeHtml(truncatedUrl)}</div>
      ${warnings.join("")}
    `;

    tip.classList.add("is-visible");

    // Position cleanly within viewport bounds
    const pad = 12;
    const tipRect = tip.getBoundingClientRect();
    let left = clientX + 14;
    let top = clientY + 18;
    if (left + tipRect.width > window.innerWidth - pad) {
      left = Math.max(pad, window.innerWidth - tipRect.width - pad);
    }
    if (top + tipRect.height > window.innerHeight - pad) {
      top = Math.max(pad, clientY - tipRect.height - 14);
    }
    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(top)}px`;
  }

  function attachLinkInspectTooltips(container) {
    const bodies = getThreadEmailBodies(container);
    bodies.forEach((body) => {
      if (body.getAttribute("data-cipher-tooltip-bound") === "true") return;
      body.setAttribute("data-cipher-tooltip-bound", "true");

      let activeHoveredAnchor = null;

      // Active links: mouseover / mouseout
      body.addEventListener("mouseover", (e) => {
        const a = e.target && e.target.closest ? e.target.closest("a[href], a[data-cipher-orig-href]") : null;
        if (!a) return;
        activeHoveredAnchor = a;
        showLinkTooltipForAnchor(a, e.clientX, e.clientY);
      });

      body.addEventListener("mouseout", (e) => {
        if (!activeHoveredAnchor) return;
        const related = e.relatedTarget;
        if (!related || !activeHoveredAnchor.contains(related)) {
          activeHoveredAnchor = null;
          hideLinkTooltip();
        }
      });

      // Disarmed links have pointer-events: none, so hit-test bounding boxes on mousemove inside div.ii.gt
      body.addEventListener("mousemove", (e) => {
        if (activeHoveredAnchor) {
          showLinkTooltipForAnchor(activeHoveredAnchor, e.clientX, e.clientY);
          return;
        }
        const disarmed = body.querySelectorAll("a.cipher-link-disarmed[data-cipher-orig-href]");
        if (!disarmed.length) return;
        let hit = null;
        for (let i = 0; i < disarmed.length; i++) {
          const r = disarmed[i].getBoundingClientRect();
          if (e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom) {
            hit = disarmed[i];
            break;
          }
        }
        if (hit) {
          showLinkTooltipForAnchor(hit, e.clientX, e.clientY);
        } else {
          hideLinkTooltip();
        }
      }, { passive: true });

      body.addEventListener("mouseleave", () => {
        activeHoveredAnchor = null;
        hideLinkTooltip();
      });
    });
  }

  function injectThreadBanner(container, data) {
    if (!container || !data) return;

    const mountTarget = getBannerMountTarget(container);
    if (!mountTarget) return;

    container._cipherThreadData = data;
    container.setAttribute(PROCESSED_THREAD_ATTR, "true");

    // Remove any existing direct child banner on the mount target (or legacy banner on container itself)
    [mountTarget, container].forEach((node) => {
      Array.from(node.children).forEach((el) => {
        if (el.classList && (el.classList.contains("cipher-banner") || el.classList.contains("thread-alert-banner"))) {
          el.remove();
        }
      });
    });

    const isPhish = data.verdict === "PHISHING";
    const isReview = !isPhish && Boolean(data.is_uncertain);
    const statusAttr = isPhish ? "phishing" : (isReview ? "review" : "safe");
    const themeAttr = resolveTheme(mountTarget);
    const themeBtnTitle = themeAttr === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode";
    const themeToggleMarkup = `
      <button type="button" class="cb-btn cb-theme-btn" data-toggle-theme title="${themeBtnTitle}" aria-label="Toggle banner dark or light mode">
        <svg class="theme-icon-moon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
        </svg>
        <svg class="theme-icon-sun" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="5"/>
          <line x1="12" y1="1" x2="12" y2="3"/>
          <line x1="12" y1="21" x2="12" y2="23"/>
          <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/>
          <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/>
          <line x1="1" y1="12" x2="3" y2="12"/>
          <line x1="21" y1="12" x2="23" y2="12"/>
          <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/>
          <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>
        </svg>
      </button>
    `;
    const pPercent = Math.round((data.p_phish || 0) * 100);

    const safeSubtype = escapeHtml(data.threat_subtype || "Phishing Detected");
    const safeCategory = escapeHtml(data.category || "General");
    const safeAction = escapeHtml(data.action_type || "FYI / Informational");
    const cleanSummaryText = String(data.summary || "Summary generated from NLP and XAI feature analysis.")
      .replace(/^(?:[🚨⚠️✓]\s*)?(?:THREAT|CAUTION|SAFE|REVIEW)?\s*TL;DR:\s*/i, "")
      .trim();
    const safeSummary = escapeHtml(cleanSummaryText);

    const banner = document.createElement("div");
    banner.className = "cipher-banner";
    banner.setAttribute("data-status", statusAttr);
    banner.setAttribute("data-theme", themeAttr);

    if (statusAttr === "safe") {
      // Ensure any previously disarmed links are restored if user overrode verdict to Safe
      setThreadLinksDisarmed(container, false);
      banner.innerHTML = `
        <details>
          <summary class="cb-header cb-header--compact">
            <div class="cb-title-group">
              <span class="cb-status-icon cb-status-icon--sm" aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                  <polyline points="9 12 11 14 15 10"/>
                </svg>
              </span>
              <div class="cb-title-stack">
                <span class="cb-verdict cb-verdict--sm">Verified Safe</span>
                <div class="cb-meta-pills">
                  <span class="cb-pill cb-pill--risk">${pPercent}% Risk</span>
                  <span class="cb-pill">${safeCategory}</span>
                  <span class="cb-pill">${safeAction}</span>
                </div>
              </div>
            </div>

            <div class="cb-actions">
              <span class="cb-details-label">Details</span>
              <svg class="cb-chevron" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <polyline points="6 9 12 15 18 9"/>
              </svg>
            </div>
          </summary>

          <div class="cb-body">
            <p class="cb-tldr"><strong>TL;DR:</strong> ${safeSummary}</p>
            <div class="cb-actions">
              <button type="button" class="cb-btn cb-btn--secondary" data-open-xai>Inspect XAI</button>
              <button type="button" class="cb-btn cb-btn--secondary" data-open-chat>Ask AI</button>
              <button type="button" class="cb-btn cb-btn--ghost" data-open-feedback>Fix Category</button>
              ${themeToggleMarkup}
            </div>
          </div>
        </details>
      `;
    } else {
      const verdictTitle = isPhish ? safeSubtype : `Review Recommended (${safeCategory})`;
      const calloutText = isPhish ? "Do not click links or reply" : "Verify sender before acting";
      const typosquatDiffMarkup = buildTyposquatDiffMarkup(data);

      // UI Upgrade 1: Auto-disarm links on PHISHING emails unless user explicitly unlocked this message
      let linksDisarmed = false;
      if (isPhish) {
        if (container._cipherLinksUserUnlocked) {
          setThreadLinksDisarmed(container, false);
          linksDisarmed = false;
        } else {
          setThreadLinksDisarmed(container, true);
          linksDisarmed = true;
        }
      }

      const disarmToggleMarkup = isPhish
        ? `<button type="button" class="cb-btn ${linksDisarmed ? "cb-btn--disarm" : "cb-btn--unlocked"}" data-toggle-disarm-links title="${linksDisarmed ? "Links are disabled for your safety. Click to re-enable." : "Links are temporarily unlocked. Click to re-lock."}">${linksDisarmed ? "🔒 Links Disarmed (Unlock)" : "🔓 Links Unlocked (Re-Lock)"}</button>`
        : "";

      banner.innerHTML = `
        <div class="cb-header">
          <div class="cb-title-group">
            <span class="cb-status-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <line x1="12" y1="8" x2="12" y2="12"/>
                <line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
            </span>
            <div class="cb-title-stack">
              <span class="cb-verdict">${verdictTitle}</span>
              <div class="cb-meta-pills">
                <span class="cb-pill cb-pill--risk">${pPercent}% Risk</span>
                <span class="cb-pill">${safeCategory}</span>
                <span class="cb-pill cb-pill--dlp" title="Sensitive PII masked before LLM analysis">
                  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                    <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                  </svg>
                  DLP Sanitized
                </span>
              </div>
            </div>
          </div>

          <div class="cb-actions">
            ${disarmToggleMarkup}
            <button type="button" class="cb-btn cb-btn--primary" data-open-xai>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <line x1="18" y1="20" x2="18" y2="10"/>
                <line x1="12" y1="20" x2="12" y2="4"/>
                <line x1="6" y1="20" x2="6" y2="14"/>
              </svg>
              Inspect XAI
            </button>
            <button type="button" class="cb-btn cb-btn--secondary" data-open-chat>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>
              </svg>
              Ask AI
            </button>
            <button type="button" class="cb-btn cb-btn--ghost" data-open-feedback title="Report wrong category or verdict">
              Fix Category
            </button>
            ${themeToggleMarkup}
          </div>
        </div>

        ${typosquatDiffMarkup}

        <div class="cb-body">
          <p class="cb-tldr"><strong>TL;DR:</strong> ${safeSummary}</p>
          <span class="cb-action-callout">${calloutText}</span>
        </div>
      `;
    }

    // UI Upgrade 3: Always bind Hover-to-Inspect Link Tooltips to opened email bodies
    attachLinkInspectTooltips(container);

    const disarmToggleBtn = banner.querySelector("[data-toggle-disarm-links]");
    if (disarmToggleBtn) {
      disarmToggleBtn.addEventListener("click", () => {
        const currentlyDisarmed = Boolean(container._cipherLinksDisarmed);
        const nextDisarmed = !currentlyDisarmed;
        container._cipherLinksUserUnlocked = !nextDisarmed;
        setThreadLinksDisarmed(container, nextDisarmed);
        disarmToggleBtn.innerText = nextDisarmed ? "🔒 Links Disarmed (Unlock)" : "🔓 Links Unlocked (Re-Lock)";
        disarmToggleBtn.className = `cb-btn ${nextDisarmed ? "cb-btn--disarm" : "cb-btn--unlocked"}`;
        disarmToggleBtn.title = nextDisarmed
          ? "Links are disabled for your safety. Click to re-enable."
          : "Links are temporarily unlocked. Click to re-lock.";
        showToast(nextDisarmed ? "🔒 Links re-locked for safe reading." : "🔓 Links unlocked — inspect hover tooltips before clicking.");
      });
    }

    const openXaiBtn = banner.querySelector("[data-open-xai]");
    if (openXaiBtn) {
      openXaiBtn.addEventListener("click", () => {
        openDualXaiModal(data);
      });
    }

    const openBtn = banner.querySelector("[data-open-chat]");
    if (openBtn) {
      openBtn.addEventListener("click", () => {
        currentActiveEmail.analysis = data;
        syncShadowWidgetTheme();
        syncChatModeUI();
        updateChatContextRibbon(data);
        if (widgetShadow) {
          const chatWindow = widgetShadow.getElementById("chatbox-window");
          if (chatWindow) {
            chatWindow.classList.add("is-open");
            const input = widgetShadow.getElementById("chat-user-input");
            if (input) input.focus();
          }
        }
      });
    }

    const feedbackBtn = banner.querySelector("[data-open-feedback]");
    if (feedbackBtn) {
      feedbackBtn.addEventListener("click", () => {
        openFeedbackModal(data, container, banner);
      });
    }

    const bannerThemeBtn = banner.querySelector("[data-toggle-theme]");
    if (bannerThemeBtn) {
      bannerThemeBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        toggleUiTheme(banner);
      });
    }

    // For div.adn.ads fallback containers, insert right AFTER the sender header block inside .gs
    if (container.matches && container.matches("div.adn.ads") && mountTarget !== container) {
      const headerBlock = Array.from(mountTarget.children).find(
        (ch) => ch.matches(".gE, .iv") || ch.querySelector(".gE")
      );
      if (headerBlock && headerBlock.nextSibling) {
        mountTarget.insertBefore(banner, headerBlock.nextSibling);
      } else if (headerBlock) {
        mountTarget.appendChild(banner);
      } else {
        mountTarget.insertBefore(banner, mountTarget.firstChild);
      }
    } else {
      mountTarget.insertBefore(banner, mountTarget.firstChild);
    }
  }

  function openFeedbackModal(data, container, banner) {
    if (!widgetShadow) return;
    const modal = widgetShadow.getElementById("feedback-modal-overlay");
    if (!modal) return;
    syncShadowWidgetTheme();

    // Track the exact container and banner instance that initiated this correction
    activeFeedbackTarget = {
      data: { ...data },
      container: container,
      banner: banner
    };

    const verdictSelect = widgetShadow.getElementById("feedback-verdict-select");
    const catSelect = widgetShadow.getElementById("feedback-category-select");
    const subtypeSelect = widgetShadow.getElementById("feedback-subtype-select");
    const subtypeGroup = widgetShadow.getElementById("feedback-subtype-group");
    const notesInput = widgetShadow.getElementById("feedback-notes-input");

    if (verdictSelect) {
      verdictSelect.value = data.verdict === "PHISHING" ? "PHISHING" : (data.is_uncertain ? "UNCERTAIN" : "BENIGN");
      if (subtypeGroup) {
        subtypeGroup.style.display = verdictSelect.value === "PHISHING" ? "block" : "none";
      }
    }
    if (catSelect) catSelect.value = data.category || "General";
    if (subtypeSelect && data.threat_subtype) subtypeSelect.value = data.threat_subtype;
    if (notesInput) notesInput.value = "";

    modal.classList.add("is-open");
  }

  function handleFeedbackSubmit() {
    if (!widgetShadow) return;
    const modal = widgetShadow.getElementById("feedback-modal-overlay");
    const verdictSelect = widgetShadow.getElementById("feedback-verdict-select");
    const catSelect = widgetShadow.getElementById("feedback-category-select");
    const subtypeSelect = widgetShadow.getElementById("feedback-subtype-select");
    const notesInput = widgetShadow.getElementById("feedback-notes-input");

    const correctedVerdict = verdictSelect ? verdictSelect.value : "BENIGN";
    const correctedCategory = catSelect ? catSelect.value : "General";
    const correctedSubtype = (correctedVerdict === "PHISHING" && subtypeSelect) ? subtypeSelect.value : null;
    const userNotes = notesInput ? notesInput.value.trim() : "";

    const targetContainer = activeFeedbackTarget?.container;
    const targetBanner = activeFeedbackTarget?.banner;
    const baseData = activeFeedbackTarget?.data || currentActiveEmail.analysis || {};

    const payload = {
      email_hash: (currentActiveEmail.sender || "") + "::" + (currentActiveEmail.subject || ""),
      sender: currentActiveEmail.sender || "",
      subject: currentActiveEmail.subject || "",
      original_verdict: baseData.verdict || "UNKNOWN",
      original_category: baseData.category || "General",
      corrected_verdict: correctedVerdict,
      corrected_category: correctedCategory,
      user_notes: userNotes
    };

    safeSendMessage({ type: "SUBMIT_FEEDBACK", payload }, (resp) => {
      const isPhish = correctedVerdict === "PHISHING";
      const isUncertain = correctedVerdict === "UNCERTAIN";
      const updatedData = {
        ...baseData,
        verdict: correctedVerdict,
        category: correctedCategory,
        display_category: correctedCategory,
        threat_subtype: correctedSubtype,
        action_type: isPhish ? "Action Required: Do NOT Click / Report Threat" : (isUncertain ? "Manual Verification Recommended" : "FYI / Informational"),
        p_phish: isPhish ? 0.95 : (isUncertain ? 0.50 : 0.05),
        is_uncertain: isUncertain,
        summary: `User Feedback Applied: Classified as ${correctedCategory} (${correctedVerdict}).`
      };

      // Apply the change to the selected banner, active context, and synchronized inbox row badge
      if (targetContainer) {
        injectThreadBanner(targetContainer, updatedData);
      } else if (targetBanner && targetBanner.parentNode) {
        injectThreadBanner(targetBanner.parentNode, updatedData);
      }

      currentActiveEmail.analysis = updatedData;
      syncMatchingInboxBadge(currentActiveEmail.subject, currentActiveEmail.sender, updatedData);

      // Update the contextual assistant ribbon for this banner
      updateChatContextRibbon(updatedData);

      if (modal) modal.classList.remove("is-open");
      showToast(`✓ Category updated to ${correctedCategory} on selected banner!`);
    });
  }

  function showToast(msg) {
    if (!widgetShadow) return;
    let toast = widgetShadow.getElementById("cipher-toast");
    if (!toast) return;
    syncShadowWidgetTheme();
    toast.innerText = msg;
    toast.classList.add("is-visible");
    setTimeout(() => {
      toast.classList.remove("is-visible");
    }, 3500);
  }

  function openDualXaiModal(data) {
    if (!widgetShadow) return;
    const modal = widgetShadow.getElementById("xai-modal-overlay");
    const modalCard = widgetShadow.getElementById("cipher-xai-modal");
    if (!modal) return;

    const emailBody = widgetShadow.getElementById("modal-email-body");
    const limeFrame = widgetShadow.getElementById("modal-lime-bars");
    const shapFrame = widgetShadow.getElementById("modal-shap-bars");
    const latencyEl = widgetShadow.getElementById("modal-xai-latency");

    const activeThreadCard = document.querySelector('div[role="main"] div.h7, div[role="main"] div.adn.ads');
    if (modalCard) {
      modalCard.setAttribute("data-theme", resolveTheme(activeThreadCard || document.body));
    }

    const limeDrivers = (data && data.xai_layer && data.xai_layer.lime && data.xai_layer.lime.top_drivers) || [];
    const shapDrivers = (data && data.xai_layer && data.xai_layer.shap && data.xai_layer.shap.top_drivers) || [];

    if (emailBody) {
      const rawExcerpt = currentActiveEmail.body || ((currentActiveEmail.subject || "") + "\n" + (currentActiveEmail.sender || ""));
      emailBody.innerHTML = highlightLimeTokens(rawExcerpt, limeDrivers);
    }

    if (latencyEl) {
      latencyEl.innerText = data && data.latency_ms
        ? `Local XAI Engine · ${Number(data.latency_ms).toFixed(2)} ms`
        : "Local XAI Engine";
    }

    renderModalBars(limeFrame, limeDrivers, false);
    renderModalBars(shapFrame, shapDrivers, true);

    modal.classList.add("is-open");
  }

  function renderModalBars(container, drivers, isShap) {
    if (!container) return;
    if (!drivers || drivers.length === 0) {
      container.innerHTML = '<div class="cx-empty-state">No decisive drivers found.</div>';
      return;
    }
    const maxVal = Math.max(...drivers.map((d) => Math.abs(d.importance || 0.1)), 0.15);
    container.innerHTML = drivers.map((d) => {
      const isRisk = d.bar_type === "risk" || d.direction === "RISK_INCREASING" || d.importance > 0;
      const normalized = Math.abs(d.importance) / maxVal;
      const widthPct = Math.min(100, Math.max(10, Math.round(normalized * 100)));
      const rawName = String(d.feature || d.label || "").replace(/^"|"$/g, "");
      const displayName = isShap ? formatShapFeatureName(rawName) : `"${rawName}"`;
      const weightText = `${d.importance > 0 ? "+" : ""}${Number(d.importance).toFixed(2)}`;
      return `
        <div class="cx-bar-row">
          <span class="cx-bar-label" title="${escapeHtml(displayName)}">${escapeHtml(displayName)}</span>
          <div class="cx-bar-track"><div class="cx-bar-fill ${isRisk ? "cx-bar-fill--risk" : "cx-bar-fill--safe"}" style="--val: ${widthPct}%;"></div></div>
          <span class="cx-bar-score ${isRisk ? "cx-bar-score--risk" : "cx-bar-score--safe"}">${escapeHtml(weightText)}</span>
        </div>
      `;
    }).join("");
  }

  function updateChatContextRibbon(analysis) {
    if (!widgetShadow) return;
    syncShadowWidgetTheme();
    const summaryEl = widgetShadow.getElementById("context-email-summary");
    const pillEl = widgetShadow.getElementById("context-status-pill");
    const threatDot = widgetShadow.getElementById("threat-indicator-dot");

    const isPhish = analysis.verdict === "PHISHING";
    const isReview = !isPhish && Boolean(analysis.is_uncertain);
    const pPercent = Math.round((analysis.p_phish || 0) * 100);

    if (summaryEl) {
      summaryEl.innerText = `${currentActiveEmail.sender || "Current Email"} · ${pPercent}% Risk`;
    }

    if (pillEl) {
      pillEl.innerText = isPhish ? "Phishing" : (isReview ? "Review" : "Safe");
      pillEl.className = `context-status-pill ${isPhish ? "status-phish" : (isReview ? "status-review" : "status-safe")}`;
    }

    if (threatDot) {
      threatDot.style.display = isPhish ? "block" : "none";
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
