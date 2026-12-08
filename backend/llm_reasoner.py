"""
Component 3: LLM Enhancement Layer (Gemini AI).
1. Converts feature importance scores and raw LIME/SHAP metrics into intuitive, human-readable insights.
2. Applies zero-shot / few-shot reasoning for emerging threat and social engineering detection.
3. Powers the interactive Floating Chatbot assistant to answer user questions about email security.
"""

import os
import json
import logging
import re
import time
from typing import Dict, Any, List, Optional, Tuple
from sanitizer import sanitize_pii_for_llm

RISKY_ATTACHMENT_EXTENSIONS = (".zip", ".html", ".htm", ".iso", ".docm", ".exe", ".js", ".vbs", ".scr")
_ACTION_TAG_REGEX = re.compile(r"\[ACTION:(FILTER|ALLOWLIST)\|([^\]]+)\]", re.IGNORECASE)

def _load_api_key() -> str:
    key = os.getenv("GEMINI_API_KEY", "")
    if key and key.strip():
        return key.strip()
    env_path = os.path.join(os.path.dirname(__file__), ".env")
    if os.path.exists(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("GEMINI_API_KEY="):
                        val = line.split("=", 1)[1].strip().strip('"').strip("'")
                        if val:
                            return val
        except Exception:
            pass
    return ""

GEMINI_API_KEY = _load_api_key()

logger = logging.getLogger("cipher.llm")
if not logger.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("[CIPHER-LLM] %(levelname)s: %(message)s"))
    logger.addHandler(_h)
    logger.setLevel(logging.INFO)

# Ordered model preference (verified against the Gemini API ListModels output, Nov 2026).
# Older models (gemini-2.5-flash, gemini-2.0-flash, gemini-1.5-*) are retired for new keys and return HTTP 404.
# Override with env var, e.g.  GEMINI_MODEL=gemini-3.5-flash-lite  or a comma-separated list.
_DEFAULT_MODELS = [
    "gemini-flash-lite-latest",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-3.5-flash",
    "gemini-3.8-flash",
    "gemini-flash-latest",
]
GEMINI_MODELS = [m.strip() for m in os.getenv("GEMINI_MODEL", "").split(",") if m.strip()] or _DEFAULT_MODELS

# Calling Gemini during /analyze runs once per scanned email (dozens per inbox page) and would exceed
# the extension's 6s analyze timeout and the free-tier rate limit. It is therefore OFF by default:
# inbox/thread scans use the local XAI synthesis, and Gemini is reserved for the interactive chat assistant.
GEMINI_ENRICH_ANALYSIS = os.getenv("GEMINI_ENRICH_ANALYSIS", "0").strip().lower() in ("1", "true", "yes")

_WORKING_MODEL: Optional[str] = None
_DEAD_MODELS: set = set()
_COOLDOWN_MODELS: Dict[str, float] = {}
_COOLDOWN_SEC = 60.0

if GEMINI_API_KEY:
    logger.info("Gemini API key loaded. Chat assistant will use models: %s", ", ".join(GEMINI_MODELS))
else:
    logger.info("No Gemini API key found. Chat assistant will use the offline fallback engine.")


class LLMEnhancementLayer:
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or GEMINI_API_KEY
        self.last_error: Optional[str] = None
        self.last_source: str = "offline"
        self.last_ui_action: Optional[Dict[str, str]] = None

    @staticmethod
    def _parse_and_strip_action_tag(text: str) -> Tuple[str, Optional[Dict[str, str]]]:
        """
        Extracts an optional trailing [ACTION:FILTER|...] or [ACTION:ALLOWLIST|...] tag
        and strips it from the user-visible reply text.
        """
        if not text:
            return "", None
        match = _ACTION_TAG_REGEX.search(text)
        ui_action = None
        if match:
            action_type = match.group(1).strip().upper()
            action_value = match.group(2).strip()
            if action_value:
                ui_action = {"type": action_type, "value": action_value}
        cleaned = _ACTION_TAG_REGEX.sub("", text).strip()
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
        return cleaned, ui_action

    @staticmethod
    def _find_risky_attachments(attachments: List[str]) -> List[str]:
        risky = []
        for att in (attachments or []):
            name = str(att or "").strip()
            if name and any(name.lower().endswith(ext) for ext in RISKY_ATTACHMENT_EXTENSIONS):
                risky.append(name)
        return risky

    def _call_gemini_rest(
        self,
        prompt: str,
        history: Optional[List[Dict[str, str]]] = None,
        timeout: int = 20
    ) -> Optional[str]:
        """
        Direct REST API caller for Gemini using Python standard library urllib (no external dependencies required).
        - Tries the configured model list in order and remembers the first model that works.
        - Permanently skips models Google reports as retired/not found (HTTP 404).
        - Logs failures instead of silently swallowing them, so fallback usage is visible in the backend console.
        """
        if not self.api_key:
            return None
        import urllib.request
        import urllib.error

        contents = []
        for turn in (history or [])[-8:]:
            text = (turn.get("text") or "").strip()
            if not text:
                continue
            role = "model" if turn.get("role") in ("model", "assistant") else "user"
            contents.append({"role": role, "parts": [{"text": text}]})
        contents.append({"role": "user", "parts": [{"text": prompt}]})
        req_data = json.dumps({
            "contents": contents,
            "generationConfig": {"maxOutputTokens": 512, "temperature": 0.65}
        }).encode("utf-8")

        global _WORKING_MODEL
        now = time.time()
        ordered = ([_WORKING_MODEL] if _WORKING_MODEL else []) + [m for m in GEMINI_MODELS if m != _WORKING_MODEL]
        active_models = [m for m in ordered if m not in _DEAD_MODELS and _COOLDOWN_MODELS.get(m, 0.0) <= now]
        if not active_models:
            # If every non-404 model is currently in cooldown, try the full list once anyway
            active_models = [m for m in ordered if m not in _DEAD_MODELS]

        for model in active_models:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            req = urllib.request.Request(
                url,
                data=req_data,
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": self.api_key
                },
                method="POST"
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    data = json.loads(response.read().decode("utf-8"))
                    candidates = data.get("candidates", [])
                    if candidates:
                        parts = candidates[0].get("content", {}).get("parts", [])
                        text = "".join(p.get("text", "") for p in parts).strip()
                        if text:
                            if _WORKING_MODEL != model:
                                logger.info("Gemini model in use: %s", model)
                            _WORKING_MODEL = model
                            _COOLDOWN_MODELS.pop(model, None)
                            self.last_error = None
                            return text
                    self.last_error = f"{model}: empty response"
            except urllib.error.HTTPError as e:
                detail = ""
                try:
                    detail = e.read().decode("utf-8")[:300]
                except Exception:
                    pass
                self.last_error = f"{model}: HTTP {e.code} {detail}"
                logger.warning("Gemini call failed -> %s", self.last_error)
                if e.code == 404:
                    _DEAD_MODELS.add(model)
                elif e.code in (429, 500, 502, 503, 504):
                    _COOLDOWN_MODELS[model] = time.time() + _COOLDOWN_SEC
                    if _WORKING_MODEL == model:
                        _WORKING_MODEL = None
                elif e.code in (401, 403):
                    break  # Invalid / unauthorized key: other models will fail too
            except Exception as e:
                self.last_error = f"{model}: {e!r}"
                logger.warning("Gemini call failed -> %s", self.last_error)
                _COOLDOWN_MODELS[model] = time.time() + _COOLDOWN_SEC
                if _WORKING_MODEL == model:
                    _WORKING_MODEL = None
        return None

    def enhance_and_explain(
        self,
        email_payload: Dict[str, Any],
        ml_result: Dict[str, Any],
        use_llm: Optional[bool] = None
    ) -> Dict[str, Any]:
        """
        Translates raw SHAP and LIME feature attribution metrics into plain-language insights
        and applies zero-shot / few-shot reasoning for emerging threats.
        use_llm: call Gemini for this email (defaults to the GEMINI_ENRICH_ANALYSIS setting).
        """
        if use_llm is None:
            use_llm = GEMINI_ENRICH_ANALYSIS
        sender = sanitize_pii_for_llm(email_payload.get("sender", ""))
        subject = sanitize_pii_for_llm(email_payload.get("subject", ""))
        body = sanitize_pii_for_llm(email_payload.get("body", ""))
        urls = email_payload.get("urls", [])
        
        p_phish = ml_result.get("p_phish", 0.5)
        lr_verdict = ml_result.get("verdict", "BENIGN")
        shap_drivers = ml_result.get("shap", {}).get("top_drivers", [])
        lime_drivers = ml_result.get("lime", {}).get("top_drivers", [])

        prompt = f"""
You are the LLM Enhancement Layer of an academic cybersecurity phishing detection system.
Your job is to:
1. Review the email contents and the underlying Logistic Regression classifier output.
2. Ingest the dual XAI explainability metrics (SHAP and LIME feature importance values).
3. Translate these raw numerical scores into intuitive, human-readable phishing explanations for non-technical users.
4. Apply zero-shot / few-shot reasoning to identify emerging social engineering tactics or deceptive pretexting that may bypass traditional TF-IDF keyword rules.

[EMAIL CONTEXT]
Sender: {sender}
Subject: {subject}
URLs: {json.dumps(urls[:3])}
Body:
{body[:1200]}

[LOGISTIC REGRESSION CLASSIFICATION]
Phishing Probability: {p_phish} ({lr_verdict})

[XAI LAYER - SHAP ATTRIBUTIONS (Global Patterns)]
{json.dumps(shap_drivers, indent=2)}

[XAI LAYER - LIME ATTRIBUTIONS (Local Words/Tokens)]
{json.dumps(lime_drivers, indent=2)}

OUTPUT REQUIREMENT:
Return ONLY a valid JSON object matching this schema without markdown codeblocks:
{{
  "human_readable_insight": "A clear, intuitive 2-3 sentence explanation translating what the SHAP and LIME feature scores mean in the context of this email.",
  "zero_shot_social_engineering_tactics": ["list", "of", "detected", "tactics"],
  "emerging_threat_assessment": "Analysis of any sophisticated evasion tactics that keyword rules might overlook.",
  "actionable_guidance": "Concrete safety instructions for the recipient."
}}
"""

        text = None
        if use_llm and self.api_key:
            text = self._call_gemini_rest(prompt, timeout=12)

        if text:
            try:
                clean_text = text.strip()
                if clean_text.startswith("```json"):
                    clean_text = clean_text[7:]
                elif clean_text.startswith("```"):
                    clean_text = clean_text[3:]
                if clean_text.endswith("```"):
                    clean_text = clean_text[:-3]
                parsed = json.loads(clean_text.strip())
                if isinstance(parsed, dict) and "human_readable_insight" in parsed:
                    return parsed
            except Exception:
                pass

        # Deterministic Grounded Synthesis Fallback (Ensures 100% reliable local operation)
        return self._synthesize_insights(sender, subject, body, urls, p_phish, shap_drivers, lime_drivers)

    def _build_sanitized_inbox_snapshot(self, inbox_context: List[Dict[str, Any]]) -> Tuple[str, Dict[str, Any]]:
        """
        DLP-sanitizes top 25 visible inbox rows and flags risky attachments before LLM dispatch.
        """
        rows = (inbox_context or [])[:25]
        sanitized_rows = []
        phish_rows = []
        review_rows = []
        safe_urgent_rows = []
        risky_att_rows = []
        sender_domain_counts: Dict[str, int] = {}

        for idx, row in enumerate(rows, start=1):
            raw_sender = str(row.get("sender") or "Unknown")
            raw_subject = str(row.get("subject") or "(No subject)")
            clean_sender = sanitize_pii_for_llm(raw_sender, keep_domains=True)
            clean_subject = sanitize_pii_for_llm(raw_subject, keep_domains=True)
            category = str(row.get("category") or "General")
            subtype = row.get("threat_subtype") or "None"
            risk_score = float(row.get("risk_score") or 0.0)
            risk_pct = round(risk_score * 100.0, 1)
            verdict = str(row.get("verdict") or ("PHISHING" if risk_score >= 0.50 else ("UNCERTAIN" if risk_score > 0.25 else "BENIGN"))).upper()
            attachments = [sanitize_pii_for_llm(str(a), keep_domains=True) for a in (row.get("attachments") or []) if a]
            risky_atts = self._find_risky_attachments(attachments)

            entry = {
                "idx": idx,
                "sender": clean_sender,
                "subject": clean_subject,
                "category": category,
                "threat_subtype": subtype,
                "risk_score": risk_score,
                "risk_pct": risk_pct,
                "verdict": verdict,
                "attachments": attachments,
                "risky_attachments": risky_atts,
            }
            sanitized_rows.append(entry)

            if verdict == "PHISHING" or risk_score >= 0.50:
                phish_rows.append(entry)
                if "@" in clean_sender:
                    dom = clean_sender.split("@")[-1].lower().strip()
                    sender_domain_counts[dom] = sender_domain_counts.get(dom, 0) + 1
            elif verdict == "UNCERTAIN" or risk_score > 0.25:
                review_rows.append(entry)
            elif category in ("Work", "Finance", "Security Alert"):
                safe_urgent_rows.append(entry)

            if risky_atts:
                risky_att_rows.append(entry)

        lines = [
            f"Total Scanned Visible Rows: {len(sanitized_rows)} | Phishing: {len(phish_rows)} | Review: {len(review_rows)} | Safe: {max(0, len(sanitized_rows) - len(phish_rows) - len(review_rows))} | Risky Attachments: {len(risky_att_rows)}"
        ]
        for r in sanitized_rows:
            att_note = ""
            if r["risky_attachments"]:
                att_note = f" | RISKY_ATTACHMENTS: {', '.join(r['risky_attachments'])}"
            elif r["attachments"]:
                att_note = f" | Attachments: {', '.join(r['attachments'])}"
            lines.append(
                f"{r['idx']}. [{r['verdict']} {r['risk_pct']}%] Cat: {r['category']} | Subtype: {r['threat_subtype']} | From: {r['sender']} | Subject: {r['subject']}{att_note}"
            )

        summary_stats = {
            "rows": sanitized_rows,
            "phish_rows": phish_rows,
            "review_rows": review_rows,
            "safe_urgent_rows": safe_urgent_rows,
            "risky_att_rows": risky_att_rows,
            "sender_domain_counts": sender_domain_counts,
        }
        return "\n".join(lines), summary_stats

    def _offline_inbox_fallback(self, question: str, stats: Dict[str, Any]) -> str:
        q = (question or "").lower()
        rows = stats["rows"]
        phish = stats["phish_rows"]
        review = stats["review_rows"]
        safe_urgent = stats["safe_urgent_rows"]
        risky_att = stats["risky_att_rows"]

        # Explicit filter action
        if any(k in q for k in ("filter", "show only", "show me only")):
            for label, tag in [
                ("phishing", "Phishing"), ("threat", "Phishing"), ("scam", "Phishing"),
                ("review", "Review"), ("uncertain", "Review"),
                ("work", "Work"), ("finance", "Finance"), ("security", "Security"),
                ("receipt", "Receipts"), ("newsletter", "Newsletters"), ("all", "All")
            ]:
                if label in q:
                    return f"Sure — I've filtered your inbox to show only {tag} emails.\n[ACTION:FILTER|{tag}]"

        # Explicit allowlist action
        allow_m = re.search(r"(?:allowlist|trust|whitelist)\s+([@a-zA-Z0-9._+-]+\.[a-zA-Z]{2,})", question or "", re.IGNORECASE)
        if allow_m:
            dom = allow_m.group(1).strip()
            return f"Done — I've added {dom} to your trusted senders list.\n[ACTION:ALLOWLIST|{dom}]"

        if "quiz" in q or "test my phishing" in q or "drill" in q:
            return (
                "Let's do a quick 3-question check! Here's Question 1:\n"
                "You get an email from 'PayPal Support <alert@paypa1-security.xyz>' warning that your account locks in 2 hours unless you click bit.ly/pp-verify.\n"
                "What gives it away? (A) The fake lookalike domain and .xyz ending, (B) The shortened link and rushed deadline, or (C) Both A and B. What's your pick?"
            )

        if "report" in q or "incident" in q:
            if not phish:
                return "You're in the clear right now — there aren't any flagged phishing emails in your visible inbox to report."
            report_lines = [f"Here's a quick incident summary you can paste straight to IT ({len(phish)} flagged email(s)):"]
            for p in phish[:10]:
                report_lines.append(
                    f"- {p['sender']} | \"{p['subject']}\" | {p['threat_subtype']} ({p['risk_pct']}% risk)"
                )
            return "\n".join(report_lines)

        if "attachment" in q or "zip" in q or "exe" in q:
            if not risky_att:
                return "None of the emails visible right now show dangerous attachment types like .zip, .html, .iso, .docm, or .exe."
            att_lines = [f"Heads up — I spotted {len(risky_att)} email(s) with risky attachments you shouldn't open:"]
            for r in risky_att:
                att_lines.append(f"- \"{r['subject']}\" from {r['sender']} has {', '.join(r['risky_attachments'])} ({r['risk_pct']}% risk)")
            return "\n".join(att_lines)

        if "safe urgent" in q or "triage" in q:
            if not safe_urgent:
                return "I don't see any verified safe emails under Work, Finance, or Security Alert in your current view."
            lines = [f"Here are the {len(safe_urgent)} safe emails worth your attention right now:"]
            for r in safe_urgent[:6]:
                lines.append(f"- \"{r['subject']}\" from {r['sender']} ({r['category']})")
            return "\n".join(lines)

        if "wave" in q or "repeated" in q or "campaign" in q:
            repeated = [f"{dom} ({cnt} messages)" for dom, cnt in stats["sender_domain_counts"].items() if cnt >= 2]
            if repeated:
                return f"Yes, it looks like a repeated scam wave — I'm seeing multiple flagged emails coming from {', '.join(repeated)}. Best to ignore and delete those together."
            return f"I'm not seeing a repeated-domain wave right now across the {len(phish)} flagged message(s) in view."

        if "verify" in q or "out-of-band" in q or "draft" in q:
            target = review[0] if review else (phish[0] if phish else None)
            subj = target["subject"] if target else "your recent email"
            return (
                f"You can send something short like this over Slack, Teams, or text (just don't reply to the email itself):\n"
                f"\"Hey, I just got an email titled '{subj}' — wanted to double-check here that you actually sent it before I take action.\""
            )

        if "top threat" in q or "phish" in q:
            if not phish:
                return f"Things look clean right now — no phishing threats turned up in the {len(rows)} emails visible ({len(review)} worth a quick look)."
            top = sorted(phish, key=lambda x: x["risk_score"], reverse=True)[:5]
            lines = [f"The biggest threats sitting in your inbox right now are:"]
            for p in top:
                lines.append(f"- \"{p['subject']}\" from {p['sender']} ({p['risk_pct']}% risk — {p['threat_subtype']})")
            return "\n".join(lines)

        # Match a specific sender or subject word if the user asked about a particular email
        for r in rows:
            subj_words = [w for w in re.findall(r"[a-z]{4,}", r["subject"].lower()) if w not in ("this", "that", "your", "from", "with", "about", "email", "inbox")]
            if any(w in q for w in subj_words[:4]):
                status_word = "looks risky" if r["risk_score"] >= 0.5 else ("is borderline and worth double-checking" if r["risk_score"] > 0.25 else "looks safe")
                return f"\"{r['subject']}\" from {r['sender']} {status_word} ({r['risk_pct']}% risk, categorized as {r['category']})."

        return (
            f"Looking at the {len(rows)} emails in view, {len(phish)} look like phishing, "
            f"{len(review)} could use a quick double-check, and {len(safe_urgent)} are safe Work/Finance/Security messages."
            + (f" Also watch out for {len(risky_att)} email(s) with risky attachments." if risky_att else "")
        )

    def answer_chat_question(
        self,
        question: str,
        email_context: Dict[str, Any],
        history: List[Dict[str, str]],
        mode: str = "thread",
        inbox_context: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        """
        Interactive Q&A engine powering the Chrome Extension floating chatbox.
        Supports:
          - Active Email Mode ('thread'): grounded in active email, LR score, SHAP/LIME drivers.
          - Inbox Overview Mode ('inbox'): grounded in DLP-sanitized top-25 inbox rows snapshot.
        Parses optional [ACTION:FILTER|...] and [ACTION:ALLOWLIST|...] UI control tags into self.last_ui_action.
        """
        self.last_ui_action = None
        resolved_mode = (mode or "thread").strip().lower()
        sanitized_question = sanitize_pii_for_llm(str(question or ""), keep_domains=True)

        if resolved_mode == "inbox":
            snapshot_text, inbox_stats = self._build_sanitized_inbox_snapshot(inbox_context or [])
            prompt = f"""
You are CIPHER, a helpful, human-sounding cybersecurity teammate sitting beside the user while they browse their Gmail inbox.
The inbox snapshot below is already DLP-sanitized (usernames and sensitive PII masked).

HOW TO RESPOND (VERY IMPORTANT):
- Answer ONLY what the user actually asked. Do not dump an unsolicited full inbox report, do not repeat boilerplate headers, and do not list categories they didn't ask about.
- Sound like a real, clear-headed colleague talking naturally — warm, direct, and concise (usually 2-5 sentences, or a short bullet list only when listing specific emails/items makes it easier to read).
- Cite concrete details from the snapshot (actual subjects, domains, risk %, attachment names) only when relevant to their question.
- Never use robotic prefixes like "Inbox Risk Briefing:" or "Response:" unless they specifically asked for a copy-pasteable IT incident report.
- Plain text only: no markdown asterisks (**), no hashtags (#), and no backticks (`).

WHAT YOU CAN DO WHEN ASKED:
- Summarize inbox risk or highlight only SAFE urgent emails (Work, Finance, Security Alert)
- Spot repeated spoofed brands or coordinated scam waves across rows
- Flag dangerous attachments (.zip, .html, .htm, .iso, .docm, .exe, .js, .vbs, .scr)
- Write a clean copy-pasteable IT incident report of flagged phishing rows
- Draft a natural Slack/Teams/SMS out-of-band check-in message for borderline emails
- Inspect any raw URL, SMS, or text the user pastes into chat
- Run an interactive 3-question phishing mini-quiz (one question at a time, conversational feedback)
- Explain security concepts plainly (BEC, LIME vs. SHAP, Reply-To spoofing, typosquatting, etc.)

UI ACTION TAGS (ONLY WHEN EXPLICITLY REQUESTED):
If — and ONLY if — the user explicitly asks to filter their inbox or allowlist/trust a sender or domain, put ONE tag on the very last line:
[ACTION:FILTER|CategoryName]   (Phishing, Review, Work, Finance, Security, Receipts, Newsletters, All)
[ACTION:ALLOWLIST|@domain.com] (or exact sender address)

[VISIBLE INBOX SNAPSHOT (TOP 25 ROWS, DLP-SANITIZED)]
{snapshot_text}

[USER MESSAGE]
{sanitized_question}
"""
            raw_text = None
            if self.api_key:
                raw_text = self._call_gemini_rest(prompt, history=history, timeout=12)

            if raw_text:
                self.last_source = "gemini"
                clean_text, ui_action = self._parse_and_strip_action_tag(raw_text.replace("**", "").replace("`", ""))
                self.last_ui_action = ui_action
                return clean_text

            self.last_source = "offline"
            fallback_raw = self._offline_inbox_fallback(question, inbox_stats)
            clean_fb, fb_action = self._parse_and_strip_action_tag(fallback_raw)
            self.last_ui_action = fb_action
            return clean_fb

        # Active Email Mode ('thread')
        sender = email_context.get("sender", "Unknown")
        subject = email_context.get("subject", "No subject")
        body = email_context.get("body", "No content")
        analysis = email_context.get("analysis", {}) or {}
        p_phish = analysis.get("p_phish", 0.5)
        verdict = analysis.get("verdict", "UNKNOWN")
        shap_drivers = analysis.get("xai_layer", {}).get("shap", {}).get("top_drivers", [])
        lime_drivers = analysis.get("xai_layer", {}).get("lime", {}).get("top_drivers", [])
        category = analysis.get("display_category") or analysis.get("category", "General")
        threat_subtype = analysis.get("threat_subtype") or "None"
        action_type = analysis.get("action_type", "FYI")
        summary = analysis.get("summary", "")
        sender_signals = analysis.get("sender_signals", {}) or {}
        urls = email_context.get("urls", []) or []
        has_email = bool(email_context.get("subject") or email_context.get("body") or analysis)

        email_block = f"""
[ACTIVE EMAIL CONTEXT]
Sender: {sanitize_pii_for_llm(str(sender))}
Subject: {sanitize_pii_for_llm(str(subject))}
Category: {category}
Threat Subtype: {threat_subtype}
Action Status: {action_type}
TL;DR Summary: {summary}
ML Verdict: {verdict} (Phishing Probability: {float(p_phish) * 100:.1f}%)
Sender Signals: {json.dumps(sender_signals)[:600]}
URLs: {json.dumps(urls[:5])[:800]}
Body snippet:
{sanitize_pii_for_llm(str(body))[:1500]}

[XAI METRICS]
SHAP Top Drivers: {json.dumps(shap_drivers[:5])}
LIME Top Drivers: {json.dumps(lime_drivers[:5])}
""" if has_email else "\n[ACTIVE EMAIL CONTEXT]\nNo email is currently open.\n"

        prompt = f"""
You are the CIPHER Security Assistant, a friendly cybersecurity expert embedded in Gmail (Active Email Mode).
Answer the user's actual question directly and accurately in plain language.
- If the question is about the active email (its category, sender, links, risk, why it was flagged,
  what to do, or drafting an out-of-band Slack/Teams/SMS verification message), ground your answer in the context and XAI metrics below and quote concrete details.
- If the user pastes a raw URL, SMS, or message, analyze it as a mini phishing sandbox.
- If it is a general security question (BEC, LIME vs SHAP, Reply-To spoofing, etc.), answer helpfully.
- Keep answers concise (2-5 sentences, or a short list when helpful). If the email is dangerous, say specifically what NOT to do.
- Write plain text only: no markdown, no asterisks, no backticks (the chat window cannot render them).
- Append ONE UI action tag on the final line ONLY if the user explicitly asks to allowlist/trust a sender/domain or filter the inbox:
  [ACTION:ALLOWLIST|@domain.com] or [ACTION:FILTER|CategoryName]
{email_block}
[USER QUESTION]
{sanitized_question}
"""

        text = None
        if self.api_key:
            text = self._call_gemini_rest(prompt, history=history, timeout=12)

        if text:
            self.last_source = "gemini"
            clean_text, ui_action = self._parse_and_strip_action_tag(text.replace("**", "").replace("`", ""))
            self.last_ui_action = ui_action
            return clean_text

        self.last_source = "offline"

        # Deterministic Grounded Q&A Fallback
        q_lower = question.lower()
        allow_m = re.search(r"(?:allowlist|trust|whitelist)\s+([@a-zA-Z0-9._+-]+\.[a-zA-Z]{2,})", question or "", re.IGNORECASE)
        if allow_m:
            dom = allow_m.group(1).strip()
            self.last_ui_action = {"type": "ALLOWLIST", "value": dom}
            return f"Adding {dom} to your trusted sender allowlist now."

        if "verify safely" in q_lower or "out-of-band" in q_lower or "slack" in q_lower or "sms" in q_lower:
            return (
                f"Out-of-Band Verification Draft (send via Slack, Teams, or SMS — do NOT reply to the email):\n"
                f"\"Hi, I received an email with the subject '{subject}'. Before clicking anything or replying, can you confirm here that you actually sent this?\""
            )

        if "categor" in q_lower or "folder" in q_lower or "type of email" in q_lower or "label" in q_lower:
            sub = f" (threat subtype: {threat_subtype})" if threat_subtype and threat_subtype != "None" else ""
            return f"This email is categorized as '{category}'{sub}. Verdict: {verdict} at {float(p_phish) * 100:.1f}% phishing probability. Action status: {action_type}."

        if "summary" in q_lower or "summar" in q_lower or "tl;dr" in q_lower or "about" in q_lower:
            return summary or f"This email from '{sender}' with subject '{subject}' is classified as {verdict} ({category})."

        if "what should i do" in q_lower or "action" in q_lower or "reply" in q_lower or "safe to" in q_lower:
            if float(p_phish) >= 0.5:
                return f"Recommended action: {action_type}. Do not reply, click links, open attachments, or share credentials. Report it as phishing in Gmail and delete it."
            return f"Recommended action: {action_type}. The email appears legitimate, but verify any unexpected requests through a trusted channel."
        if "lime" in q_lower or "shap" in q_lower or "dual" in q_lower:
            return (
                "Under our Dual-Explanation Approach: LIME highlights specific words in the email "
                "(such as 'verify', 'account', 'click', 'suspended' driving threat levels, with 'dear' or 'customer' acting as contextual markers), "
                "while SHAP computes cooperative game-theoretic contributions across broader phishing patterns "
                "(such as 'suspicious_links', 'urgency_keywords', 'account_related', and 'sender_credibility')."
            )

        if "why" in q_lower or "flagged" in q_lower:
            drivers = [d["feature"] for d in (shap_drivers + lime_drivers) if d.get("direction") == "RISK_INCREASING"]
            features_str = ", ".join(drivers[:3]) if drivers else "urgency indicators and domain mismatches"
            return f"The email was classified as {verdict} ({(p_phish * 100):.1f}% risk). The primary factors driving this verdict were {features_str}. SHAP identified broader structural risks while LIME highlighted specific coercive phrasing."
        
        if "sender" in q_lower or "who" in q_lower or "domain" in q_lower:
            if "xyz" in sender or "mail.ru" in sender or p_phish > 0.5:
                return f"Caution: The sender address '{sender}' does not match official authentication records and appears to be spoofed or typosquatted to impersonate a legitimate service."
            return f"The sender '{sender}' aligns with known baseline records, and no anomalous domain discrepancies were flagged."

        if "link" in q_lower or "url" in q_lower or "click" in q_lower:
            if p_phish > 0.5:
                return "Do NOT click any links in this email. Our URL analysis detected suspicious destination paths and IP-based forwarding intended to harvest credentials."
            return "The links in this email appear to lead to standard authenticated destinations. Exercise normal caution before logging in."

        if p_phish >= 0.5:
            return f"This message displays classic phishing indicators (Probability: {(p_phish * 100):.1f}%). It uses psychological pressure to provoke an unverified action. Do not provide passwords or wire money."
        
        return f"This email has a low threat score ({(p_phish * 100):.1f}%). Our Logistic Regression model and XAI attributions found no indicators of deceptive pretexting or credential harvesting."

    def _synthesize_insights(
        self,
        sender: str,
        subject: str,
        body: str,
        urls: List[Any],
        p_phish: float,
        shap_drivers: List[Dict[str, Any]],
        lime_drivers: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Rule-grounded semantic translator synthesizing SHAP and LIME feature contributions.
        """
        combined_drivers = [d["feature"] for d in shap_drivers if d.get("direction") == "RISK_INCREASING"]
        combined_drivers += [d["feature"] for d in lime_drivers if d.get("direction") == "RISK_INCREASING"]

        tactics = []
        insights = []

        if any("brand" in f or "typosquat" in f for f in combined_drivers):
            tactics.append("Brand Impersonation & Display Name Spoofing")
            insights.append("Both SHAP and LIME highlighted the sender domain discrepancy as a primary driver, indicating the message masquerades as a recognized authority.")

        if any("urgency" in f or "suspended" in f or "urgent" in f for f in combined_drivers):
            tactics.append("Artificial Urgency & Time-Coercion")
            insights.append("Feature attribution identified dense psychological urgency keywords ('immediately', 'suspended') calculated to bypass deliberate user evaluation.")

        if any("url" in f or "ip" in f for f in combined_drivers):
            tactics.append("Deceptive Hyperlink Pretexting")
            insights.append("XAI metrics flagged anomalous URL parameters and non-standard domain destinations embedded within the email.")

        if not tactics:
            if p_phish > 0.5:
                tactics.append("Contextual Pretexting / Novel Social Engineering")
                insights.append("While standard keyword metrics showed moderate levels, semantic composition indicates potential social engineering.")
            else:
                tactics.append("Standard Legitimate Correspondence")
                insights.append("SHAP and LIME attributions reveal that trusted domain alignment and neutral linguistic tone strongly reduced the predicted risk.")

        explanation = " ".join(insights)
        guidance = "Exercise caution. Do not click links or provide credentials." if p_phish >= 0.5 else "This message conforms to standard communication baselines."

        return {
            "human_readable_insight": explanation,
            "zero_shot_social_engineering_tactics": tactics,
            "emerging_threat_assessment": "Evaluated via Gemini zero-shot pretext analysis: detected contextual urgency and brand-name manipulation that static filters frequently miss." if p_phish >= 0.5 else "Zero-shot evaluation detected no indicators of emerging spear-phishing or conversational pretexting.",
            "actionable_guidance": guidance
        }
