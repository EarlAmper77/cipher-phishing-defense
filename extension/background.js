/**
 * CIPHER Background Service Worker (Manifest V3).
 * Handles low-latency asynchronous API calls to local ML and LLM endpoints,
 * manages in-memory caching, and coordinates message routing.
 */

const BACKEND_BASE_URL = "http://127.0.0.1:8000";
const CACHE_SCHEMA_VERSION = 5;

// In-memory LRU cache for inspected email hashes
const analysisCache = new Map();
// Deduplicates concurrent identical /analyze requests (e.g. 3-level in-thread banners for the same message)
const inFlightAnalysis = new Map();
// Cross-view cache linking inbox preview rows with verified full-thread post-scan verdicts
const subjectCache = new Map();

// Concurrency queue so 50 simultaneous inbox row scans don't stall behind browser socket limits or trigger timeouts
const MAX_CONCURRENT_ANALYSES = 6;
let activeAnalysesCount = 0;
const analysisWaitQueue = [];

function acquireAnalysisSlot() {
  if (activeAnalysesCount < MAX_CONCURRENT_ANALYSES) {
    activeAnalysesCount += 1;
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    analysisWaitQueue.push(resolve);
  });
}

function releaseAnalysisSlot() {
  if (analysisWaitQueue.length > 0) {
    const nextResolve = analysisWaitQueue.shift();
    nextResolve();
  } else {
    activeAnalysesCount = Math.max(0, activeAnalysesCount - 1);
  }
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

function persistSubjectCache() {
  const obj = {};
  const entries = Array.from(subjectCache.entries()).slice(-150);
  for (const [k, v] of entries) {
    obj[k] = v;
  }
  chrome.storage.local.set({
    cipherCacheVersion: CACHE_SCHEMA_VERSION,
    persistedSubjectCache: obj
  });
}

// Local session telemetry metrics
let telemetryStats = {
  totalScanned: 0,
  threatsDetected: 0,
  avgLatencyMs: 0,
  recentLatencies: [],
  categories: {
    "Work": 0,
    "Finance": 0,
    "Security Alert": 0,
    "Receipts / Orders": 0,
    "Newsletters / Marketing": 0,
    "Social": 0,
    "General": 0
  },
  threatSubtypes: {
    "Credential Harvesting": 0,
    "Invoice / Payment Fraud": 0,
    "Executive Impersonation (BEC)": 0,
    "Malicious Links & Attachments": 0
  },
  feedbackCount: 0
};

// Cached allowlist and denylist
let senderAllowlist = [];
let senderDenylist = [];

// Restore telemetry stats, lists, and subject caches from persistent local storage
chrome.storage.local.get(
  ["cipherCacheVersion", "telemetryStats", "senderAllowlist", "trustedSenders", "senderDenylist", "persistedSubjectCache"],
  (result) => {
    if (chrome.runtime.lastError || !result) return;
    if (result.telemetryStats) {
      telemetryStats = { ...telemetryStats, ...result.telemetryStats };
    }
    const mergedAllow = new Set([
      ...(Array.isArray(result.senderAllowlist) ? result.senderAllowlist : []),
      ...(Array.isArray(result.trustedSenders) ? result.trustedSenders : [])
    ]);
    senderAllowlist = Array.from(mergedAllow);
    if (Array.isArray(result.senderDenylist)) {
      senderDenylist = result.senderDenylist;
    }
    if (result.cipherCacheVersion === CACHE_SCHEMA_VERSION) {
      if (result.persistedSubjectCache && typeof result.persistedSubjectCache === "object") {
        for (const [k, v] of Object.entries(result.persistedSubjectCache)) {
          subjectCache.set(k, v);
        }
      }
    } else {
      // Flush legacy cache format to eliminate stale prescan/post-scan mismatches
      chrome.storage.local.set({
        cipherCacheVersion: CACHE_SCHEMA_VERSION,
        persistedSubjectCache: {},
        persistedRowCache: {}
      });
    }
  }
);

function computeEmailHash(payload, isPreview = false) {
  if (!payload) return "null_payload";
  const mode = isPreview ? "preview" : "thread";
  const sender = (payload.sender || "").trim().toLowerCase();
  const subject = normalizeSubject(payload.subject);
  const bodySlice = (payload.body || "").slice(0, 200);
  const urlCount = Array.isArray(payload.urls) ? payload.urls.length : 0;
  const seed = `${mode}::${sender}::${subject}::${urlCount}::${bodySlice}`;
  
  let hash = 0;
  for (let i = 0; i < seed.length; i++) {
    hash = (hash << 5) - hash + seed.charCodeAt(i);
    hash |= 0;
  }
  return hash.toString();
}

/**
 * Global message router
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) {
    sendResponse({ success: false, error: "Invalid message format" });
    return false;
  }

  // 1. Asynchronous Email Analysis (TF-IDF + Logistic Regression + SHAP & LIME)
  if (message.type === "ANALYZE_EMAIL") {
    handleEmailAnalysis(message.payload, message.isPreview)
      .then((data) => sendResponse({ success: true, data }))
      .catch((err) => sendResponse({ success: false, error: err.message || "Analysis failed" }));
    return true; // Keep asynchronous channel open
  }

  // 2. Asynchronous Gemini AI Chat Assistant Query
  if (message.type === "CHAT_QUERY") {
    handleChatQuery(message.payload)
      .then((data) => sendResponse({ success: true, data }))
      .catch((err) => sendResponse({ success: false, error: err.message || "Chat query failed" }));
    return true;
  }

  // 3. Telemetry Query for Popup Dashboard
  if (message.type === "GET_TELEMETRY") {
    sendResponse({ success: true, stats: telemetryStats });
    return false;
  }

  // 4. Submit Category / Verdict Feedback Correction
  if (message.type === "SUBMIT_FEEDBACK") {
    handleSubmitFeedback(message.payload)
      .then((data) => sendResponse({ success: true, data }))
      .catch((err) => sendResponse({ success: false, error: err.message || "Feedback failed" }));
    return true;
  }

  // 5. Query Feedback Statistics
  if (message.type === "GET_FEEDBACK_STATS") {
    fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/feedback/stats`, 3000)
      .then((res) => res.json())
      .then((stats) => sendResponse({ success: true, stats }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  // 6. Manage Allow / Deny Lists
  if (message.type === "GET_LISTS") {
    sendResponse({ success: true, allowlist: senderAllowlist, denylist: senderDenylist });
    return false;
  }

  if (message.type === "SET_LISTS") {
    senderAllowlist = message.payload.allowlist || [];
    senderDenylist = message.payload.denylist || [];
    chrome.storage.local.set({ senderAllowlist, trustedSenders: senderAllowlist, senderDenylist });
    analysisCache.clear();
    sendResponse({ success: true });
    return false;
  }

  if (message.type === "ADD_ALLOWLIST_ENTRY") {
    const entry = String((message.payload && message.payload.entry) || "").trim().toLowerCase();
    if (entry && !senderAllowlist.includes(entry)) {
      senderAllowlist.push(entry);
    }
    chrome.storage.local.set({ senderAllowlist, trustedSenders: senderAllowlist });
    analysisCache.clear();
    sendResponse({ success: true, allowlist: senderAllowlist, added: entry });
    return false;
  }

  // 7. Backend Health & Connectivity Check
  if (message.type === "TEST_CONNECTION") {
    fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/health`, 3000)
      .then((res) => res.json())
      .then((health) => sendResponse({ success: true, health }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  // 8. Official Gmail Read-Only API Full Pre-Scan Controls
  if (message.type === "GMAIL_STATUS") {
    fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/gmail/status`, 4000)
      .then((res) => res.json())
      .then((status) => sendResponse({ success: true, status }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (message.type === "GMAIL_CONNECT") {
    fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/gmail/connect`, 8000, { method: "POST" })
      .then((res) => res.json())
      .then((data) => {
        analysisCache.clear();
        subjectCache.clear();
        chrome.storage.local.set({ persistedSubjectCache: {}, persistedRowCache: {} });
        sendResponse({ success: true, data });
      })
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (message.type === "GMAIL_DISCONNECT") {
    fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/gmail/disconnect`, 5000, { method: "POST" })
      .then((res) => res.json())
      .then((data) => {
        analysisCache.clear();
        subjectCache.clear();
        chrome.storage.local.set({ persistedSubjectCache: {}, persistedRowCache: {} });
        sendResponse({ success: true, data });
      })
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }
});

/**
 * Fetch wrapper with timeout abort controller
 */
async function fetchWithTimeout(resource, timeout = 7000, options = {}) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(resource, {
      ...options,
      signal: controller.signal
    });
    return response;
  } finally {
    clearTimeout(id);
  }
}

/**
 * Dispatches analysis to backend with caching for 0ms re-evaluation
 */
async function handleEmailAnalysis(payload, isPreviewFlag) {
  if (!payload) throw new Error("Empty email payload provided");

  const isPreview = typeof isPreviewFlag === "boolean"
    ? isPreviewFlag
    : (payload.body || "").length < 250;

  const senderClean = (payload.sender || "").toLowerCase();

  // 1. Check User-Defined Allowlist
  const isAllowlisted = senderAllowlist.some((item) => item && senderClean.includes(item.toLowerCase()));
  if (isAllowlisted) {
    return {
      verdict: "BENIGN",
      risk_label: "Verified Benign (Allowlisted)",
      p_phish: 0.01,
      model_type: "Allowlist Rule",
      category: "Work",
      display_category: "Trusted Sender",
      threat_subtype: null,
      action_type: "FYI / Informational",
      confidence: 1.0,
      is_uncertain: false,
      summary: `✓ SAFE: Sender ${payload.sender} is verified on your trusted allowlist.`,
      sender_signals: { trust_score: 99, signals: ["Trusted in user allowlist"] },
      xai_layer: {
        shap: { top_drivers: [{ feature: "sender_credibility", label: "allowlisted (-0.20)", importance: -0.2, bar_type: "safe" }] },
        lime: { top_drivers: [{ feature: "allowlisted", label: "trusted (-0.20)", importance: -0.2, bar_type: "safe" }] }
      },
      latency_ms: 1
    };
  }

  // 2. Check User-Defined Denylist
  const isDenylisted = senderDenylist.some((item) => item && senderClean.includes(item.toLowerCase()));
  if (isDenylisted) {
    return {
      verdict: "PHISHING",
      risk_label: "High Risk Phishing (Denylisted)",
      p_phish: 0.99,
      model_type: "Denylist Rule",
      category: "Security Alert",
      display_category: "Blocked Sender",
      threat_subtype: "Denylisted Sender",
      action_type: "Action Required: Do NOT Click / Blocked",
      confidence: 1.0,
      is_uncertain: false,
      summary: `🚨 THREAT: Sender ${payload.sender} is on your blocked denylist.`,
      sender_signals: { trust_score: 0, signals: ["Sender in user blocklist"] },
      xai_layer: {
        shap: { top_drivers: [{ feature: "denylisted_sender", label: "denylist (+0.25)", importance: 0.25, bar_type: "risk" }] },
        lime: { top_drivers: [{ feature: "denylisted", label: "blocked (+0.25)", importance: 0.25, bar_type: "risk" }] }
      },
      latency_ms: 1
    };
  }

  const threadKeys = computeThreadKeys(payload.sender, payload.subject);

  // If this is an inbox prescan and a verified full-thread scan already exists, reuse it so prescan === post-scan
  if (isPreview) {
    for (const tk of threadKeys) {
      if (subjectCache.has(tk)) {
        return subjectCache.get(tk);
      }
    }
  }

  const key = computeEmailHash(payload, isPreview);
  if (analysisCache.has(key)) {
    const cached = analysisCache.get(key);
    if (!isPreview && threadKeys.length > 0) {
      threadKeys.forEach((tk) => subjectCache.set(tk, cached));
      persistSubjectCache();
    }
    return cached;
  }

  if (inFlightAnalysis.has(key)) {
    return await inFlightAnalysis.get(key);
  }

  const requestPromise = (async () => {
    await acquireAnalysisSlot();
    try {
      const response = await fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/analyze`, 8500, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...payload, is_preview: isPreview })
      });

      if (!response.ok) {
        throw new Error(`Backend API error: HTTP ${response.status}`);
      }

      const analysis = await response.json();

      // Update telemetry counters
      telemetryStats.totalScanned += 1;
      if (analysis.verdict === "PHISHING") {
        telemetryStats.threatsDetected += 1;
      }

      if (analysis.category && telemetryStats.categories && telemetryStats.categories[analysis.category] !== undefined) {
        telemetryStats.categories[analysis.category] += 1;
      }
      if (analysis.threat_subtype && telemetryStats.threatSubtypes && telemetryStats.threatSubtypes[analysis.threat_subtype] !== undefined) {
        telemetryStats.threatSubtypes[analysis.threat_subtype] += 1;
      }

      const lat = analysis.latency_ms || 3;
      telemetryStats.recentLatencies.push(lat);
      if (telemetryStats.recentLatencies.length > 25) {
        telemetryStats.recentLatencies.shift();
      }
      const sum = telemetryStats.recentLatencies.reduce((a, b) => a + b, 0);
      telemetryStats.avgLatencyMs = Math.round(sum / telemetryStats.recentLatencies.length);

      // Maintain cache bound
      if (analysisCache.size > 250) {
        const oldest = analysisCache.keys().next().value;
        analysisCache.delete(oldest);
      }
      analysisCache.set(key, analysis);

      // Store ONLY opened full-thread scans in subjectCache so inbox rows with shared subjects never collide
      if (!isPreview && threadKeys.length > 0) {
        threadKeys.forEach((tk) => subjectCache.set(tk, analysis));
        persistSubjectCache();
      }

      chrome.storage.local.set({
        telemetryStats,
        latestAnalysis: analysis
      });

      return analysis;
    } finally {
      releaseAnalysisSlot();
    }
  })();

  inFlightAnalysis.set(key, requestPromise);
  try {
    return await requestPromise;
  } finally {
    inFlightAnalysis.delete(key);
  }
}

/**
 * Handles user feedback submission ("Wrong Category?" loop)
 */
async function handleSubmitFeedback(payload) {
  if (!payload) throw new Error("Empty feedback payload");

  let backendResult = { success: true };
  try {
    const response = await fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/feedback`, 6000, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (response.ok) {
      backendResult = await response.json();
    }
  } catch (err) {
    console.warn("Backend feedback endpoint offline, recorded locally:", err);
  }

  telemetryStats.feedbackCount = (telemetryStats.feedbackCount || 0) + 1;

  // Clear in-memory analysisCache so reopening the email reflects the corrected verdict
  analysisCache.clear();

  const feedbackKeys = computeThreadKeys(payload.sender, payload.subject);
  if (feedbackKeys.length > 0) {
    const existing = feedbackKeys.map((tk) => subjectCache.get(tk)).find(Boolean) || {};
    const updated = {
      ...existing,
      verdict: payload.corrected_verdict,
      category: payload.corrected_category,
      display_category: payload.corrected_category,
      is_uncertain: payload.corrected_verdict === "UNCERTAIN"
    };
    if (payload.corrected_verdict === "PHISHING") {
      updated.p_phish = Math.max(updated.p_phish || 0, 0.95);
      updated.summary = `User feedback applied: marked as ${payload.corrected_category} (PHISHING). Do not click links or share credentials.`;
    } else if (payload.corrected_verdict === "UNCERTAIN") {
      updated.p_phish = 0.50;
      updated.threat_subtype = null;
      updated.summary = `User feedback applied: flagged for manual review under ${payload.corrected_category}.`;
    } else {
      updated.p_phish = Math.min(updated.p_phish || 0.05, 0.05);
      updated.threat_subtype = null;
      updated.summary = `User feedback applied: verified safe under ${payload.corrected_category}.`;
    }
    feedbackKeys.forEach((tk) => subjectCache.set(tk, updated));
    persistSubjectCache();
  }

  chrome.storage.local.set({ telemetryStats });
  return backendResult;
}

/**
 * Dispatches conversational message + active email or inbox context to Gemini AI backend
 */
async function handleChatQuery(payload) {
  const userMessage = payload && (payload.message || payload.question);
  if (!userMessage) {
    throw new Error("Missing message in chat payload");
  }

  const mode = (payload.mode === "inbox" || payload.mode === "thread") ? payload.mode : "thread";
  const bodyObj = {
    message: userMessage,
    question: userMessage,
    mode: mode,
    email_context: payload.emailContext || null,
    inbox_context: Array.isArray(payload.inboxContext) ? payload.inboxContext : null,
    history: payload.history || []
  };

  const response = await fetchWithTimeout(`${BACKEND_BASE_URL}/api/v1/chat`, 45000, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(bodyObj)
  });

  if (!response.ok) {
    throw new Error(`Chat API error: HTTP ${response.status}`);
  }

  return await response.json();
}
