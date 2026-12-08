/**
 * CIPHER Extension Popup Script.
 * Renders telemetry, hero email risk card, tab navigation, theme toggle, and Dual XAI mini-charts.
 * Strict Separation of Concerns: Zero inline styles in markup.
 */

document.addEventListener("DOMContentLoaded", () => {
  const scannedCountEl = document.getElementById("scanned-count");
  const threatsCountEl = document.getElementById("threats-count");
  const phishProbEl = document.getElementById("phish-probability");
  const urgencyScoreText = document.getElementById("urgency-score-text");
  const urgencyFillBar = document.getElementById("urgency-fill-bar");
  const urgencyCaption = document.getElementById("urgency-caption");
  const verdictText = document.getElementById("verdict-text");
  const statusDot = document.getElementById("status-dot");
  const statusText = document.getElementById("status-text");
  const themeToggleBtn = document.getElementById("popup-theme-toggle");

  const feedbackCountEl = document.getElementById("feedback-count");
  const allowlistInput = document.getElementById("allowlist-input");
  const allowlistAddBtn = document.getElementById("allowlist-add-btn");
  const allowlistItemsContainer = document.getElementById("allowlist-items");
  const gmailApiBadge = document.getElementById("gmail-api-badge");
  const gmailApiCaption = document.getElementById("gmail-api-caption");
  const gmailConnectBtn = document.getElementById("gmail-connect-btn");
  const gmailDisconnectBtn = document.getElementById("gmail-disconnect-btn");

  // Theme initialization & live sync across Popup, AI Chatbot, and Result Banners
  function applyPopupTheme(theme) {
    const resolved = theme === "dark" ? "dark" : "light";
    document.body.setAttribute("data-theme", resolved);
    if (themeToggleBtn) {
      themeToggleBtn.title = resolved === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode";
    }
  }

  const defaultTheme = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";

  if (themeToggleBtn) {
    themeToggleBtn.addEventListener("click", () => {
      const next = document.body.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyPopupTheme(next);
      chrome.storage.local.set({ cipherUiTheme: next, cipherPopupTheme: next });
    });
  }

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    const themeChange = changes.cipherUiTheme || changes.cipherPopupTheme;
    if (themeChange && (themeChange.newValue === "dark" || themeChange.newValue === "light")) {
      applyPopupTheme(themeChange.newValue);
    }
  });

  // Tab navigation
  const tabBtns = document.querySelectorAll(".popup-tab-btn");
  const tabPanels = document.querySelectorAll(".popup-tab-panel");
  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      tabBtns.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      tabPanels.forEach((panel) => {
        panel.classList.toggle("is-active", panel.id === `tab-${target}`);
      });
    });
  });

  // 1. Fetch current telemetry, theme & allowlist from storage
  chrome.storage.local.get(["telemetryStats", "latestAnalysis", "senderAllowlist", "cipherUiTheme", "cipherPopupTheme"], (result) => {
    if (chrome.runtime.lastError || !result) return;
    applyPopupTheme(result.cipherUiTheme || result.cipherPopupTheme || defaultTheme);
    if (result.telemetryStats) {
      renderTelemetry(result.telemetryStats);
    }
    if (result.latestAnalysis) {
      renderAnalysisState(result.latestAnalysis);
    } else {
      setUrgencyScore(0, "STANDBY", "Select an email in Gmail to inspect its real-time threat score.");
    }
    renderAllowlist(result.senderAllowlist || []);
  });

  // 2. Query background worker for live status check
  chrome.runtime.sendMessage({ type: "GET_TELEMETRY" }, (response) => {
    if (chrome.runtime.lastError) return;
    if (response && response.success && response.stats) {
      renderTelemetry(response.stats);
    }
  });

  function renderTelemetry(stats) {
    const threatsCount = stats.threatsDetected || 0;
    if (scannedCountEl) scannedCountEl.innerText = stats.totalScanned || 0;
    if (threatsCountEl) threatsCountEl.innerText = threatsCount;
    if (feedbackCountEl) feedbackCountEl.innerText = stats.feedbackCount || 0;

    const cats = stats.categories || {};
    const elWork = document.getElementById("cat-work");
    const elFin = document.getElementById("cat-finance");
    const elSec = document.getElementById("cat-security");
    const elRec = document.getElementById("cat-receipts");
    const elNews = document.getElementById("cat-newsletters");
    const elThreats = document.getElementById("cat-threats");
    const elTotal = document.getElementById("cat-total-count");

    if (elWork) elWork.innerText = cats["Work"] || 0;
    if (elFin) elFin.innerText = cats["Finance"] || 0;
    if (elSec) elSec.innerText = cats["Security Alert"] || 0;
    if (elRec) elRec.innerText = cats["Receipts / Orders"] || 0;
    if (elNews) elNews.innerText = cats["Newsletters / Marketing"] || 0;
    if (elThreats) elThreats.innerText = threatsCount;
    if (elTotal) elTotal.innerText = `${stats.totalScanned || 0} emails`;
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

  function formatShapFeatureName(raw) {
    const clean = String(raw || "").replace(/^"|"$/g, "").trim();
    if (!clean) return "";
    return clean
      .split("_")
      .map((w) => (w ? w.charAt(0).toUpperCase() + w.slice(1) : ""))
      .join(" ");
  }

  // 3. Allowlist management
  function renderAllowlist(list) {
    if (!allowlistItemsContainer) return;
    if (!list || list.length === 0) {
      allowlistItemsContainer.innerHTML = '<div class="allowlist-empty">No trusted senders added yet.</div>';
      return;
    }
    allowlistItemsContainer.innerHTML = list.map((item, idx) => `
      <div class="allowlist-row">
        <span class="allowlist-row-text">${escapeHtml(item)}</span>
        <button type="button" data-idx="${idx}" class="remove-allowlist-btn" title="Remove" aria-label="Remove sender">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
            <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
          </svg>
        </button>
      </div>
    `).join("");

    allowlistItemsContainer.querySelectorAll(".remove-allowlist-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = parseInt(btn.getAttribute("data-idx"), 10);
        chrome.storage.local.get(["senderAllowlist", "senderDenylist"], (res) => {
          const cur = res.senderAllowlist || [];
          cur.splice(idx, 1);
          chrome.runtime.sendMessage({ type: "SET_LISTS", payload: { allowlist: cur, denylist: res.senderDenylist || [] } }, () => {
            renderAllowlist(cur);
          });
        });
      });
    });
  }

  function addAllowlistEntry() {
    if (!allowlistInput) return;
    const val = allowlistInput.value.trim().toLowerCase();
    if (!val) return;
    chrome.storage.local.get(["senderAllowlist", "senderDenylist"], (res) => {
      const cur = res.senderAllowlist || [];
      if (!cur.includes(val)) {
        cur.push(val);
        chrome.runtime.sendMessage({ type: "SET_LISTS", payload: { allowlist: cur, denylist: res.senderDenylist || [] } }, () => {
          renderAllowlist(cur);
          allowlistInput.value = "";
        });
      }
    });
  }

  if (allowlistAddBtn && allowlistInput) {
    allowlistAddBtn.addEventListener("click", addAllowlistEntry);
    allowlistInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") addAllowlistEntry();
    });
  }

  chrome.runtime.sendMessage({ type: "TEST_CONNECTION" }, (response) => {
    if (!chrome.runtime.lastError && response && response.success) {
      statusDot.className = "status-dot";
      statusText.innerText = "Engine Online";
    } else {
      statusDot.className = "status-dot offline";
      statusText.innerText = "Backend Offline";
    }
  });

  function renderGmailApiStatus(st) {
    if (!gmailApiBadge || !gmailApiCaption || !gmailConnectBtn || !gmailDisconnectBtn) return;
    if (st && st.connected) {
      gmailApiBadge.innerText = "Full Pre-Scan";
      gmailApiBadge.className = "gmail-api-badge is-connected";
      gmailApiCaption.innerText = st.account_email
        ? `Connected (${st.account_email}). Scanning full unread bodies & links.`
        : "Connected (read-only). Scanning full unread bodies & links.";
      gmailConnectBtn.hidden = true;
      gmailDisconnectBtn.hidden = false;
    } else if (st && st.has_credentials) {
      gmailApiBadge.innerText = "Ready";
      gmailApiBadge.className = "gmail-api-badge";
      gmailApiCaption.innerText = st.last_error || st.setup_hint || "Click Connect Gmail to enable full unread pre-scanning.";
      gmailConnectBtn.hidden = false;
      gmailDisconnectBtn.hidden = true;
    } else {
      gmailApiBadge.innerText = "DOM Mode";
      gmailApiBadge.className = "gmail-api-badge";
      gmailApiCaption.innerText = (st && st.setup_hint) || "Add backend/gmail_credentials.json to enable full unread pre-scanning.";
      gmailConnectBtn.hidden = false;
      gmailDisconnectBtn.hidden = true;
    }
  }

  function refreshGmailApiStatus() {
    chrome.runtime.sendMessage({ type: "GMAIL_STATUS" }, (response) => {
      if (chrome.runtime.lastError) return;
      if (response && response.success && response.status) {
        renderGmailApiStatus(response.status);
      }
    });
  }

  refreshGmailApiStatus();

  if (gmailConnectBtn) {
    gmailConnectBtn.addEventListener("click", () => {
      gmailConnectBtn.disabled = true;
      gmailConnectBtn.innerText = "Opening Google Sign-In…";
      chrome.runtime.sendMessage({ type: "GMAIL_CONNECT" }, (response) => {
        gmailConnectBtn.disabled = false;
        gmailConnectBtn.innerText = "Connect Gmail (Read-Only)";
        if (response && response.success && response.data && response.data.started) {
          if (gmailApiCaption) {
            gmailApiCaption.innerText = "Complete Google Sign-In in the browser tab, then refresh Gmail.";
          }
          setTimeout(refreshGmailApiStatus, 3000);
        } else {
          if (gmailApiCaption) {
            gmailApiCaption.innerText = (response && response.data && response.data.error) || "Place Desktop OAuth JSON at backend/gmail_credentials.json first.";
          }
        }
      });
    });
  }

  if (gmailDisconnectBtn) {
    gmailDisconnectBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "GMAIL_DISCONNECT" }, () => {
        refreshGmailApiStatus();
      });
    });
  }

  function renderAnalysisState(analysis) {
    const pPhish = analysis.p_phish !== undefined ? analysis.p_phish : 0;
    const pPercent = Math.round(pPhish * 100);
    phishProbEl.innerText = `${pPercent}%`;

    // Compute urgency score from SHAP urgency_keywords/urgency_density or p_phish
    let urgencyScore = pPercent;
    const shapDrivers = (analysis && analysis.xai_layer && analysis.xai_layer.shap && analysis.xai_layer.shap.top_drivers) || [];
    const urgencyDriver = shapDrivers.find((d) => {
      const cleanName = String(d.feature || "").replace(/"/g, "");
      return cleanName === "urgency_keywords" || cleanName === "urgency_density";
    });
    if (urgencyDriver && urgencyDriver.importance > 0) {
      const scaled = urgencyDriver.importance <= 1 ? Math.round(urgencyDriver.importance * 500) : Math.round(urgencyDriver.importance * 3);
      urgencyScore = Math.min(100, Math.max(urgencyScore, scaled));
    }

    // Set verdict badge
    const verdict = analysis.verdict || (pPhish >= 0.5 ? "PHISHING" : "BENIGN");
    verdictText.innerText = verdict === "PHISHING" ? "Phishing" : (analysis.is_uncertain ? "Review" : "Verified Safe");
    verdictText.className = `hero-verdict-pill ${verdict === "PHISHING" ? "pill-danger" : (analysis.is_uncertain || pPercent >= 35 ? "pill-warning" : "pill-safe")}`;

    // Apply highlight class to Phish Probability
    phishProbEl.className = "metric-value";
    if (pPercent < 35) {
      phishProbEl.classList.add("highlight-safe");
    } else if (pPercent < 70) {
      phishProbEl.classList.add("highlight-warning");
    } else {
      phishProbEl.classList.add("highlight-danger");
    }

    // Update dynamic urgency indicator
    const insight = analysis && analysis.llm_enhancement ? analysis.llm_enhancement.human_readable_insight : null;
    setUrgencyScore(urgencyScore, verdict, insight);

    // Render Dual XAI Mini Bars (LIME vs. SHAP)
    const limeDrivers = (analysis && analysis.xai_layer && analysis.xai_layer.lime && analysis.xai_layer.lime.top_drivers) || [];
    renderMiniBars("popup-lime-bars", limeDrivers, false);
    renderMiniBars("popup-shap-bars", shapDrivers, true);
  }

  function renderMiniBars(containerId, drivers, isShap) {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!drivers || drivers.length === 0) {
      el.innerHTML = '<div class="mini-empty">No drivers found</div>';
      return;
    }
    const maxVal = Math.max(...drivers.map((d) => Math.abs(d.importance || 0.1)), 0.15);
    el.innerHTML = drivers.slice(0, 5).map((d) => {
      const isRisk = d.bar_type === "risk" || d.direction === "RISK_INCREASING" || d.importance > 0;
      const normalized = Math.abs(d.importance) / maxVal;
      const widthPct = Math.min(100, Math.max(12, Math.round(normalized * 100)));
      const rawName = String(d.feature || d.label || "").replace(/^"|"$/g, "");
      const displayName = isShap ? formatShapFeatureName(rawName) : `"${rawName}"`;
      const weightText = `${d.importance > 0 ? "+" : ""}${Number(d.importance).toFixed(2)}`;
      return `
        <div class="mini-bar-item">
          <div class="mini-bar-header">
            <span class="mini-bar-name" title="${escapeHtml(displayName)}">${escapeHtml(displayName)}</span>
            <span class="mini-bar-weight ${isRisk ? "weight-risk" : "weight-safe"}">${escapeHtml(weightText)}</span>
          </div>
          <div class="mini-bar-track">
            <div class="mini-bar-fill ${isRisk ? "bar-risk" : "bar-safe"}" style="width: ${widthPct}%;"></div>
          </div>
        </div>
      `;
    }).join("");
  }

  /**
   * Updates Urgency Indicator bar and dynamically toggles Safe / Warning / Danger CSS classes
   */
  function setUrgencyScore(score, verdict, captionText) {
    const bounded = Math.max(0, Math.min(100, Math.round(score)));
    urgencyScoreText.innerText = `${bounded} / 100`;
    urgencyFillBar.style.width = `${bounded}%`;

    urgencyFillBar.className = "urgency-fill";
    if (bounded < 35) {
      urgencyFillBar.classList.add("level-low");
      if (captionText) urgencyCaption.innerText = captionText;
    } else if (bounded < 70) {
      urgencyFillBar.classList.add("level-medium");
      if (captionText) urgencyCaption.innerText = captionText;
    } else {
      urgencyFillBar.classList.add("level-high");
      urgencyCaption.innerText = captionText || "High psychological coercion and urgency triggers detected.";
    }
  }
});
