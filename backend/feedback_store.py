"""
Feedback Store & Active Learning Loop for CIPHER.
Stores user corrections ("Wrong Category?", "False Positive/Negative")
and tracks override analytics to support continuous feedback and few-shot calibration.
"""

import os
import re
import json
import time
from typing import Dict, Any, List, Optional

FEEDBACK_DIR = os.path.join(os.path.dirname(__file__), "data")
FEEDBACK_FILE = os.path.join(FEEDBACK_DIR, "feedback_store.jsonl")


def _normalize_subject(subject: str) -> str:
    cleaned = re.sub(r"^(\s*(re|fwd|fw)\s*:\s*)+", "", subject or "", flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", cleaned).strip().lower()


class FeedbackStore:
    def __init__(self):
        os.makedirs(FEEDBACK_DIR, exist_ok=True)
        if not os.path.exists(FEEDBACK_FILE):
            with open(FEEDBACK_FILE, "w", encoding="utf-8") as f:
                pass  # create empty file

    def record_feedback(
        self,
        email_hash: str,
        sender: str,
        subject: str,
        original_verdict: str,
        original_category: str,
        corrected_verdict: str,
        corrected_category: str,
        user_notes: Optional[str] = ""
    ) -> Dict[str, Any]:
        """Records a user correction to feedback store."""
        entry = {
            "email_hash": email_hash,
            "sender": sender,
            "subject": subject,
            "original_verdict": original_verdict,
            "original_category": original_category,
            "corrected_verdict": corrected_verdict,
            "corrected_category": corrected_category,
            "user_notes": user_notes or "",
            "timestamp": time.time(),
            "formatted_time": time.strftime("%Y-%m-%d %H:%M:%S")
        }

        with open(FEEDBACK_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

        return entry

    def get_feedback_for_email(
        self,
        sender: str = "",
        subject: str = "",
        email_hash: str = ""
    ) -> Optional[Dict[str, Any]]:
        """Finds the most recent user feedback matching this email's sender, subject, or hash."""
        if not os.path.exists(FEEDBACK_FILE):
            return None
        entries: List[Dict[str, Any]] = []
        with open(FEEDBACK_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except Exception:
                        continue

        norm_subj = _normalize_subject(subject)
        clean_sender = (sender or "").strip().lower()
        clean_hash = (email_hash or "").strip().lower()
        for e in reversed(entries):
            e_hash = (e.get("email_hash") or "").strip().lower()
            e_subj = _normalize_subject(e.get("subject") or "")
            e_sender = (e.get("sender") or "").strip().lower()
            if clean_hash and e_hash and clean_hash == e_hash:
                return e
            if clean_sender and e_sender and norm_subj and e_subj:
                if clean_sender == e_sender and norm_subj == e_subj:
                    return e
            elif norm_subj and e_subj and norm_subj == e_subj and (not clean_sender or not e_sender):
                return e
        return None

    def get_stats(self) -> Dict[str, Any]:
        """Computes summary statistics and override counts from feedback log."""
        entries: List[Dict[str, Any]] = []
        if os.path.exists(FEEDBACK_FILE):
            with open(FEEDBACK_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            entries.append(json.loads(line))
                        except Exception:
                            continue

        total = len(entries)
        overrides = 0
        category_corrections = {}

        for e in entries:
            is_verdict_override = e.get("original_verdict") != e.get("corrected_verdict")
            is_cat_override = e.get("original_category") != e.get("corrected_category")
            if is_verdict_override or is_cat_override:
                overrides += 1
            
            c_cat = e.get("corrected_category", "Unknown")
            category_corrections[c_cat] = category_corrections.get(c_cat, 0) + 1

        recent = entries[-10:]
        recent.reverse()

        return {
            "total_feedbacks": total,
            "ai_overrides": overrides,
            "category_corrections": category_corrections,
            "recent_entries": recent
        }

