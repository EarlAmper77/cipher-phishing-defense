"""
FastAPI Server for Phishing Detection Framework.
Implements the exact architecture:
- Email Input via Chrome Extension
- Component 1: TF-IDF vectorization + custom NLP features + Logistic Regression classifier
- Component 2: Dual XAI Layer (SHAP and LIME feature interpretability)
- Component 3: LLM Enhancement Layer (Gemini AI) translating SHAP/LIME metrics, zero-shot threat analysis,
               and interactive Q&A endpoint for the Chrome Extension floating chatbox
- Component 4: Real-time alerting via Chrome Extension UI overlay
"""

import threading
import time
from typing import Dict, Any, List, Optional
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from sanitizer import deobfuscate_email
from feature_extractor import extract_features
from detector import LogisticRegressionPhishingDetector
from llm_reasoner import LLMEnhancementLayer
from feedback_store import FeedbackStore
from gmail_client import GmailReadOnlyClient

app = FastAPI(
    title="CIPHER Phishing Defense Framework API",
    version="2.2.0",
    description="Real-time phishing detection & categorization in Gmail via Chrome Extension, TF-IDF + Logistic Regression, SHAP + LIME XAI, and Gemini AI chat enhancement."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize modules
detector = LogisticRegressionPhishingDetector()
llm_enhancer = LLMEnhancementLayer()
feedback_store = FeedbackStore()
gmail_client = GmailReadOnlyClient()


class EmailUrl(BaseModel):
    href: str
    text: Optional[str] = ""


class EmailAnalysisRequest(BaseModel):
    subject: str = Field(default="", description="Email subject line")
    sender: str = Field(default="", description="Sender address")
    reply_to: Optional[str] = Field(default="", description="Reply-to address")
    display_name: Optional[str] = Field(default="", description="Display name")
    body: str = Field(default="", description="Plain text email body")
    html: Optional[str] = Field(default="", description="Raw HTML")
    urls: Optional[List[EmailUrl]] = Field(default=[], description="Extracted URLs")
    api_key: Optional[str] = Field(default=None, description="Optional runtime Gemini key")
    is_preview: Optional[bool] = Field(default=False, description="True when dispatched from pre-open inbox row")
    gmail_message_id: Optional[str] = Field(default="", description="Optional Gmail legacy message ID for full read-only pre-scan")
    gmail_thread_id: Optional[str] = Field(default="", description="Optional Gmail legacy thread ID for full read-only pre-scan")
    account_email: Optional[str] = Field(default="", description="Currently active Gmail account in browser tab")


class InboxRowSummary(BaseModel):
    sender: str = Field(default="", description="Row sender email or display name")
    subject: str = Field(default="", description="Row email subject")
    category: str = Field(default="General", description="Assigned CIPHER email category")
    threat_subtype: Optional[str] = Field(default=None, description="Assigned threat subtype if flagged")
    risk_score: float = Field(default=0.0, description="Phishing probability score (0.0 to 1.0)")
    verdict: Optional[str] = Field(default=None, description="Optional verdict label (PHISHING, UNCERTAIN, BENIGN)")
    attachments: List[str] = Field(default_factory=list, description="Visible Gmail attachment filenames")


class ChatRequest(BaseModel):
    message: Optional[str] = Field(default=None, description="User's security question or command")
    question: Optional[str] = Field(default=None, description="Legacy alias for message")
    mode: str = Field(default="thread", description="Chat mode: 'thread' or 'inbox'")
    email_context: Optional[Dict[str, Any]] = Field(default=None, description="Current active email context")
    inbox_context: Optional[List[InboxRowSummary]] = Field(default=None, description="Top visible inbox rows summary")
    history: List[Dict[str, str]] = Field(default_factory=list, description="Conversation history")
    api_key: Optional[str] = Field(default=None, description="Optional runtime Gemini key")


# Preserve backwards-compatible alias
ChatQueryRequest = ChatRequest


class FeedbackSubmissionRequest(BaseModel):
    email_hash: Optional[str] = ""
    sender: Optional[str] = ""
    subject: Optional[str] = ""
    original_verdict: str = "BENIGN"
    original_category: str = "General"
    corrected_verdict: str = "BENIGN"
    corrected_category: str = "General"
    user_notes: Optional[str] = ""


@app.get("/api/v1/health")
async def health():
    return {
        "status": "healthy",
        "framework": "Gmail Phishing Detection with XAI & LLM",
        "classifier": "Logistic Regression (TF-IDF + Custom NLP Features)",
        "real_model_loaded": bool(getattr(detector, "has_real_model", False)),
        "model_metrics": getattr(detector, "real_model_metrics", {}),
        "xai_methods": ["SHAP (SHapley Additive exPlanations)", "LIME (Local Interpretable Model-agnostic Explanations)"],
        "llm_layer": "Gemini AI (Feature Translation, Zero-Shot Threat Detection, & Interactive Chat)",
        "deployment": "Google Chrome Extension UI Overlay (Shadow DOM)",
        "version": "2.3.0"
    }


@app.post("/api/v1/analyze")
def analyze_email(req: EmailAnalysisRequest):
    t_start = time.perf_counter()
    
    payload = {
        "subject": req.subject,
        "sender": req.sender,
        "reply_to": req.reply_to or "",
        "display_name": req.display_name or "",
        "body": req.body,
        "html": req.html or "",
        "urls": [u.model_dump() for u in (req.urls or [])]
    }

    scan_depth = "dom_preview" if req.is_preview else "full_thread_dom"

    # Full-Email Unread Pre-Scan Hydration:
    # For inbox row previews (is_preview=True), use cached Gmail API hydration immediately in 0ms
    # and warm cache asynchronously in the background so network latency never stalls inbox rendering.
    if gmail_client.is_connected():
        cache_key = (
            (req.gmail_message_id or "").strip()
            or (req.gmail_thread_id or "").strip()
            or f"{req.sender.strip().lower()}::{req.subject.strip().lower()}"
        )
        cached_entry = gmail_client._cache.get(cache_key) if cache_key else None
        hydrated = cached_entry[1] if (cached_entry and (time.time() - cached_entry[0]) < gmail_client._cache_ttl_sec) else None

        if not hydrated and not req.is_preview:
            hydrated = gmail_client.fetch_full_email(
                message_id=req.gmail_message_id or "",
                thread_id=req.gmail_thread_id or "",
                sender=req.sender,
                subject=req.subject,
                active_account=req.account_email or "",
                is_preview=False,
            )
        elif not hydrated and req.is_preview:
            threading.Thread(
                target=gmail_client.fetch_full_email,
                kwargs={
                    "message_id": req.gmail_message_id or "",
                    "thread_id": req.gmail_thread_id or "",
                    "sender": req.sender,
                    "subject": req.subject,
                    "active_account": req.account_email or "",
                    "is_preview": True,
                },
                daemon=True,
            ).start()

        if hydrated:
            if req.is_preview:
                payload = {
                    "subject": hydrated.get("subject") or req.subject,
                    "sender": hydrated.get("sender") or req.sender,
                    "reply_to": hydrated.get("reply_to") or "",
                    "display_name": hydrated.get("display_name") or req.display_name or "",
                    "body": hydrated.get("body") or req.body,
                    "html": hydrated.get("html") or "",
                    "urls": hydrated.get("urls") or [],
                }
                scan_depth = "full_gmail_api"
            elif not payload["reply_to"] and hydrated.get("reply_to"):
                # Keep post-open Reply-To header aligned with the pre-open Gmail API header
                payload["reply_to"] = hydrated["reply_to"]
    
    # 1. Ingestion & Preprocessing
    sanitized_email, evasion_telemetry = deobfuscate_email(payload)
    
    # 2. Component 1: Custom NLP feature extraction + TF-IDF
    nlp_features, _ = extract_features(sanitized_email, evasion_telemetry)
    full_text = f"{sanitized_email.get('subject', '')} {sanitized_email.get('body', '')}"
    
    # 3. Component 1 & 2: Logistic Regression + SHAP + LIME + Categorization
    ml_result = detector.predict_and_explain(
        full_text,
        nlp_features,
        email_metadata=sanitized_email
    )

    # 3b. Active Learning Check: Honor user feedback corrections if present
    fb_sender = sanitized_email.get("sender", "")
    fb_subject = sanitized_email.get("subject", "")
    fb_entry = feedback_store.get_feedback_for_email(
        sender=fb_sender,
        subject=fb_subject,
        email_hash=f"{fb_sender}::{fb_subject}"
    )
    if fb_entry:
        corr_verdict = fb_entry.get("corrected_verdict")
        corr_category = fb_entry.get("corrected_category")
        if corr_verdict:
            ml_result["verdict"] = corr_verdict
            if corr_verdict == "PHISHING":
                ml_result["p_phish"] = max(ml_result["p_phish"], 0.95)
                ml_result["is_uncertain"] = False
                ml_result["risk_label"] = "High Risk Phishing (User Feedback)"
                ml_result["action_type"] = "Action Required: Do NOT Click / Report Threat"
                ml_result["summary"] = f"User feedback applied: marked as {corr_category or ml_result.get('category')} (PHISHING). Do not click links or share credentials."
            elif corr_verdict == "UNCERTAIN":
                ml_result["p_phish"] = 0.50
                ml_result["is_uncertain"] = True
                ml_result["threat_subtype"] = None
                ml_result["risk_label"] = "Review Recommended (User Feedback)"
                ml_result["action_type"] = "Manual Verification Recommended"
                ml_result["summary"] = f"User feedback applied: flagged for manual review under {corr_category or ml_result.get('category')}."
            else:
                ml_result["p_phish"] = min(ml_result["p_phish"], 0.05)
                ml_result["is_uncertain"] = False
                ml_result["threat_subtype"] = None
                ml_result["risk_label"] = "Verified Benign (User Feedback)"
                ml_result["action_type"] = "FYI / Informational"
                ml_result["summary"] = f"User feedback applied: verified safe under {corr_category or ml_result.get('category')}."
        if corr_category:
            ml_result["category"] = corr_category
            ml_result["display_category"] = corr_category
    
    # 4. Component 3: LLM Enhancement Layer (Gemini AI)
    enhancer = LLMEnhancementLayer(api_key=req.api_key) if req.api_key else llm_enhancer
    llm_insights = enhancer.enhance_and_explain(sanitized_email, ml_result)
    
    total_elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
    
    return {
        "verdict": ml_result["verdict"],
        "risk_label": ml_result["risk_label"],
        "p_phish": ml_result["p_phish"],
        "model_type": ml_result["model_type"],
        "category": ml_result.get("category", "General"),
        "display_category": ml_result.get("display_category", "General"),
        "threat_subtype": ml_result.get("threat_subtype"),
        "action_type": ml_result.get("action_type", "FYI / Informational"),
        "confidence": ml_result.get("confidence", 0.8),
        "is_uncertain": ml_result.get("is_uncertain", False),
        "uncertainty_reason": ml_result.get("uncertainty_reason"),
        "summary": ml_result.get("summary", ""),
        "sender_signals": ml_result.get("sender_signals", {}),
        "categorization": ml_result.get("categorization", {}),
        "xai_layer": ml_result.get("xai_layer", {
            "shap": ml_result["shap"],
            "lime": ml_result["lime"]
        }),
        "llm_enhancement": llm_insights,
        "scan_depth": scan_depth,
        "latency_ms": total_elapsed_ms
    }


@app.post("/api/v1/chat")
def chat_endpoint(req: ChatRequest):
    """
    Interactive Q&A endpoint powering the Chrome Extension floating chatbox.
    Supports both Active Email Mode ('thread') and Inbox Overview Mode ('inbox'),
    grounded in DLP-sanitized context, SHAP/LIME metrics, and optional Chat-to-UI action tags.
    Declared as a sync endpoint so FastAPI runs the blocking Gemini HTTP call in a worker thread.
    """
    t_start = time.perf_counter()
    user_message = (req.message or req.question or "").strip()
    if not user_message:
        return {
            "reply": "Please enter a security question or paste a suspicious message/URL to check.",
            "ui_action": None,
            "engine": "Gemini Security AI",
            "source": "offline",
            "llm_error": None,
            "latency_ms": 0.0,
        }

    enhancer = LLMEnhancementLayer(api_key=req.api_key) if req.api_key else LLMEnhancementLayer()
    inbox_rows = [row.model_dump() for row in (req.inbox_context or [])]
    clean_reply = enhancer.answer_chat_question(
        question=user_message,
        email_context=req.email_context or {},
        history=req.history or [],
        mode=(req.mode or "thread").strip().lower(),
        inbox_context=inbox_rows,
    )
    elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)

    return {
        "reply": clean_reply,
        "ui_action": enhancer.last_ui_action,
        "engine": "Gemini Security AI" if enhancer.last_source == "gemini" else "Offline Engine (Gemini unavailable)",
        "source": enhancer.last_source,
        "llm_error": enhancer.last_error if enhancer.last_source != "gemini" else None,
        "latency_ms": elapsed_ms,
    }


@app.post("/api/v1/feedback")
async def record_feedback_endpoint(req: FeedbackSubmissionRequest):
    """
    Active Learning Feedback Loop:
    Records user corrections ('Wrong Category?' or 'Wrong Verdict') to local storage
    for continuous model calibration and audit logging.
    """
    entry = feedback_store.record_feedback(
        email_hash=req.email_hash or "",
        sender=req.sender or "",
        subject=req.subject or "",
        original_verdict=req.original_verdict,
        original_category=req.original_category,
        corrected_verdict=req.corrected_verdict,
        corrected_category=req.corrected_category,
        user_notes=req.user_notes or ""
    )
    stats = feedback_store.get_stats()
    return {
        "success": True,
        "recorded": entry,
        "stats": stats
    }


@app.get("/api/v1/feedback/stats")
async def feedback_stats_endpoint():
    """Returns analytics on user category and threat corrections."""
    return feedback_store.get_stats()


@app.get("/api/v1/gmail/status")
def gmail_status_endpoint():
    """Returns connection status of the official Gmail Read-Only API for full unread pre-scanning."""
    return gmail_client.get_status()


@app.post("/api/v1/gmail/connect")
def gmail_connect_endpoint():
    """Launches the local OAuth2 browser consent flow for gmail.readonly full pre-scanning."""
    return gmail_client.start_oauth_flow()


@app.post("/api/v1/gmail/disconnect")
def gmail_disconnect_endpoint():
    """Revokes local Gmail API token storage and returns to DOM-only scanning."""
    gmail_client.disconnect()
    return {"disconnected": True, "status": gmail_client.get_status()}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
