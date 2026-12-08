"""
Email Categorization & Threat Subtyping Engine for CIPHER.
Implements:
1. Threat Subtypes: Credential Harvesting, Invoice/Payment Fraud, Executive Impersonation (BEC), Malicious Links & Attachments.
2. Topic / Type Labels: Security Alert, Finance, Work, Receipts/Orders, Newsletters/Marketing, Social, General.
3. Action Types: Action Required (Urgent), Needs Reply, Meeting/Calendar, Receipt/Record, FYI/Informational.
4. Sender Signals: Lookalike domain detection, Display name brand spoof, Trust score (0-100).
5. Confidence & Uncertainty Calibration: Identifies borderline / uncertain classifications for human review.
6. Local Grounded TL;DR Summary Generation.
"""

import re
from typing import Dict, Any, List, Optional, Tuple


class EmailCategorizer:
    def __init__(self):
        # Protected brands for impersonation & spoof checks
        self.popular_brands = {
            "google": ["google.com", "gmail.com", "googlemail.com"],
            "microsoft": ["microsoft.com", "office365.com", "live.com", "outlook.com"],
            "apple": ["apple.com", "icloud.com"],
            "paypal": ["paypal.com"],
            "amazon": ["amazon.com", "amazon.co.uk", "amazon.de"],
            "netflix": ["netflix.com"],
            "bank of america": ["bankofamerica.com", "bofa.com"],
            "chase": ["chase.com", "jpmorganchase.com"],
            "wells fargo": ["wellsfargo.com"],
            "citibank": ["citi.com", "citibank.com"],
            "dhl": ["dhl.com"],
            "fedex": ["fedex.com"],
            "ups": ["ups.com"],
            "dropbox": ["dropbox.com"],
            "meta": ["meta.com", "facebook.com", "instagram.com"],
            "linkedin": ["linkedin.com"],
            "cnn": ["cnn.com"],
            "bbc": ["bbc.co.uk", "bbc.com"],
            "yahoo": ["yahoo.com"],
            "ebay": ["ebay.com"],
            "walmart": ["walmart.com"],
            "twitter": ["twitter.com", "x.com"],
            "github": ["github.com"],
            "stripe": ["stripe.com"],
            "uber": ["uber.com"],
            "shein": ["shein.com", "sheinnotice.com"],
            "shopee": ["shopee.ph", "shopee.com"],
            "lazada": ["lazada.com.ph", "lazada.com"],
            "gcash": ["gcash.com"],
            "bdo": ["bdo.com.ph"],
            "bpi": ["bpi.com.ph"],
            "maya": ["maya.ph", "paymaya.com"],
            "docusign": ["docusign.com", "docusign.net"],
            "usps": ["usps.com"],
            "irs": ["irs.gov"]
        }

        # Topic detection keywords
        self.topic_keywords = {
            "Security Alert": [
                "security alert", "two-factor", "2fa", "verification code", "sign-in attempt",
                "new login", "password reset", "unauthorized access", "suspicious activity",
                "security warning", "authentication", "one-time passcode", "otp"
            ],
            "Finance": [
                "invoice", "wire transfer", "payment due", "remittance", "statement",
                "bank account", "billing", "purchase order", "tax", "payroll", "balance",
                "funds", "deposit", "ach payment", "overdue", "financial report"
            ],
            "Work": [
                "project", "meeting", "roadmap", "jira", "sprint", "agenda", "quarterly",
                "sync", "presentation", "deck", "pull request", "github", "slack",
                "team", "deadline", "deliverable", "colleagues", "standup", "client"
            ],
            "Receipts / Orders": [
                "order confirmation", "receipt", "your order", "tracking number", "shipped",
                "delivery", "package", "arriving", "store purchase", "uber", "doordash",
                "amazon order", "subscription renewed", "thank you for your order"
            ],
            "Newsletters / Marketing": [
                "unsubscribe", "view in browser", "promotional", "discount", "special offer",
                "weekly digest", "newsletter", "webinar", "limited time", "coupon",
                "sale ends", "black friday", "cyber monday", "opt out", "daily top 10",
                "daily", "top 10", "digest"
            ],
            "Social": [
                "friend request", "connection", "tagged you", "retweet", "new follower",
                "liked your", "commented on", "linkedin notification", "invitation to connect"
            ]
        }

        # Threat subtype keywords
        self.threat_subtype_rules = {
            "Credential Harvesting": [
                "password", "login", "verify your account", "account suspended", "account is suspended",
                "sign in to confirm", "unauthorized login", "compromised", "credentials", "reactivate",
                "session expired", "validate your identity", "verify identity", "click here to verify",
                "security credentials", "update password"
            ],
            "Invoice / Payment Fraud": [
                "wire transfer", "banking details updated", "new bank", "new bank account", "invoice overdue",
                "overdue", "urgent payment", "remittance advice", "wire instructions",
                "payment required immediately", "ach transfer", "bank routing", "unpaid invoice", "swift code"
            ],
            "Executive Impersonation (BEC)": [
                "are you at your desk", "confidential request", "urgent task", "gift card",
                "from my ipad", "sent from my iphone", "i need a quick favor", "keep this strictly confidential",
                "ceo", "cfo", "director", "wire urgently", "in a meeting right now"
            ],
            "Malicious Links & Attachments": [
                "download attached", "invoice.pdf.exe", "statement.zip", "see attached document",
                "shared a file with you on onedrive", "dropbox link", "macro enabled",
                "enable content to view", "review attached file"
            ]
        }

        # Action type indicators
        self.action_rules = {
            "Action Required (Urgent)": [
                "immediately", "urgent action", "within 24 hours", "suspended if not",
                "deadline today", "action required", "mandatory", "asap"
            ],
            "Needs Reply": [
                "please reply", "let me know", "can you confirm", "waiting for your response",
                "thoughts?", "feedback needed", "could you please clarify", "what do you think"
            ],
            "Meeting / Calendar": [
                "meeting invite", "calendar invitation", "schedule a time", "zoom link",
                "google meet", "calendar", "agenda attached", "sync at", "let's meet"
            ],
            "Receipt / Record": [
                "receipt for", "order placed", "order summary", "shipped to", "payment received"
            ]
        }

    def analyze_sender_signals(
        self,
        sender: str,
        display_name: str,
        reply_to: str = "",
        nlp_features: Optional[Dict[str, float]] = None,
        subject: str = ""
    ) -> Dict[str, Any]:
        """
        Analyzes sender signals:
        - Domain reputation
        - Display name & subject vs domain mismatch (Brand Spoofing / BEC)
        - Lookalike domain spoofing
        - Trust score (0-100)
        """
        sender_lower = (sender or "").lower().strip()
        disp_lower = (display_name or "").lower().strip()
        reply_lower = (reply_to or "").lower().strip()
        subj_lower = (subject or "").lower().strip()
        features = nlp_features or {}

        # Extract domain
        sender_domain = ""
        if "@" in sender_lower:
            sender_domain = sender_lower.split("@")[-1].strip().rstrip(">")

        reply_domain = ""
        if "@" in reply_lower:
            reply_domain = reply_lower.split("@")[-1].strip().rstrip(">")

        flags = []
        trust_score = 85  # default base trust for regular email

        # 1. Brand Spoofing check (via brand list)
        claimed_brand = None
        expected_domain = None
        sender_is_official_brand = bool(sender_domain) and any(
            any(sender_domain == d or sender_domain.endswith("." + d) for d in doms)
            for doms in self.popular_brands.values()
        )
        for brand, legitimate_domains in self.popular_brands.items():
            brand_pat = rf'\b{re.escape(brand)}\b'
            in_disp = bool(re.search(brand_pat, disp_lower))
            in_sender = brand in sender_lower if len(brand) >= 4 else bool(re.search(brand_pat, sender_lower))
            in_subj = (not sender_is_official_brand) and bool(re.search(brand_pat, subj_lower))
            if in_disp or in_sender or in_subj:
                claimed_brand = brand
                if sender_domain and not any(sender_domain == d or sender_domain.endswith("." + d) for d in legitimate_domains):
                    expected_domain = legitimate_domains[0]
                    flags.append(f"Brand Impersonation: Claims to be '{brand.title()}' but sent from non-official domain '{sender_domain}'")
                    trust_score -= 50
                break

        # 1b. Explicit domain claims in subject or display name (e.g. "CNN.com", "PayPal.com")
        dom_claim = re.search(r'\b([a-zA-Z0-9-]{3,}\.(?:com|org|net|gov|edu|co|io|cc))\b', f"{disp_lower} {subj_lower}")
        if dom_claim:
            claimed_dom = dom_claim.group(1).lower()
            if sender_domain and claimed_dom != sender_domain and not sender_domain.endswith("." + claimed_dom):
                if not claimed_brand:
                    claimed_brand = claimed_dom.split('.')[0]
                if not expected_domain:
                    expected_domain = claimed_dom
                flags.append(f"Brand Impersonation: Claims domain '{claimed_dom}' but sent from non-official domain '{sender_domain}'")
                trust_score -= 50

        # 2. Reply-to mismatch
        if reply_domain and sender_domain and reply_domain != sender_domain:
            flags.append(f"Reply-To Mismatch: Responses route to '{reply_domain}' instead of sender '{sender_domain}'")
            trust_score -= 25

        # 3. Suspicious free webmail for institutional / corporate pretexts
        free_webmails = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me", "aol.com"]
        if claimed_brand and claimed_brand not in ["google", "microsoft"]:
            if sender_domain in free_webmails:
                flags.append(f"Suspicious Webmail: Institutional brand '{claimed_brand.title()}' using generic free webmail (@{sender_domain})")
                trust_score -= 30

        # 4. Check NLP features for typosquatting / suspect TLD
        is_typosquat = features.get("sender_typosquat", 0) > 0
        if is_typosquat:
            if not expected_domain and sender_domain:
                try:
                    from feature_extractor import min_brand_levenshtein
                    dist, closest = min_brand_levenshtein(sender_domain)
                    if 1 <= dist <= 2 and closest and closest != "none":
                        expected_domain = (self.popular_brands.get(closest) or [f"{closest}.com"])[0]
                        if not claimed_brand:
                            claimed_brand = closest
                except Exception:
                    pass
            flags.append(f"Lookalike Domain: Typosquatted sender domain '{sender_domain}' detected")
            trust_score -= 40

        if features.get("suspicious_sender_tld", 0) > 0:
            flags.append(f"High-Risk TLD: Domain uses suspicious top-level domain extension")
            trust_score -= 20

        # Bound trust score
        trust_score = max(5, min(98, trust_score))

        return {
            "sender_domain": sender_domain,
            "claimed_brand": claimed_brand,
            "expected_domain": expected_domain,
            "is_typosquat": is_typosquat,
            "trust_score": trust_score,
            "reputation_label": "High Trust" if trust_score >= 75 else ("Medium / Caution" if trust_score >= 45 else "Low / Untrusted"),
            "signals": flags,
            "is_brand_spoof": features.get("display_brand_spoof", 0) > 0 or (claimed_brand is not None and trust_score < 50)
        }

    def categorize(
        self,
        subject: str,
        body: str,
        p_phish: float,
        verdict: str,
        nlp_features: Optional[Dict[str, float]] = None,
        sender_signals: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Determines:
        1. Threat Subtype (if phishing or suspicious)
        2. Primary Topic / Category Label
        3. Action Type
        4. Confidence & Uncertainty calibration
        5. Explanatory drivers for the category
        """
        text_lower = f"{subject or ''} {body or ''}".lower()
        features = nlp_features or {}
        signals = sender_signals or {}

        # ---------------------------------------------------------
        # 1. Threat Subtype (for Phishing or Suspicious emails)
        # ---------------------------------------------------------
        threat_subtype = None
        threat_subtype_score = 0
        subtype_matches = {}

        if p_phish >= 0.35 or verdict == "PHISHING":
            has_cred_kw = any(w in text_lower for w in ["password", "verify", "login", "account", "credential", "suspend", "locked", "l0cked"])
            has_fin_kw = any(w in text_lower for w in ["invoice", "wire", "payment", "bank", "billing", "overdue", "routing"])
            has_bec_kw = any(w in text_lower for w in ["ceo", "cfo", "director", "gift card", "at your desk", "quick favor", "board meeting"])
            for subtype, kw_list in self.threat_subtype_rules.items():
                count = sum(1 for kw in kw_list if kw in text_lower)
                # Structural boosts
                if subtype == "Credential Harvesting" and has_cred_kw and not has_fin_kw:
                    count += 3
                elif subtype == "Invoice / Payment Fraud" and (features.get("financial_density", 0) > 0 or has_fin_kw):
                    count += 3
                elif subtype == "Executive Impersonation (BEC)" and (has_bec_kw or ((signals.get("is_brand_spoof") or features.get("display_brand_spoof", 0) > 0) and not has_cred_kw and not has_fin_kw)):
                    count += 3
                elif subtype == "Malicious Links & Attachments" and (features.get("num_shortened_urls", 0) > 0 or features.get("num_ip_urls", 0) > 0 or features.get("num_urls", 0) >= 3 or features.get("url_typosquat", 0) > 0):
                    count += 2

                subtype_matches[subtype] = count

            # Pick highest match
            best_subtype = max(subtype_matches, key=subtype_matches.get)
            if subtype_matches[best_subtype] > 0:
                threat_subtype = best_subtype
            else:
                threat_subtype = "Credential Harvesting" if p_phish >= 0.5 else "Suspicious Correspondence"

        # ---------------------------------------------------------
        # 2. Topic / Type Category
        # ---------------------------------------------------------
        topic_scores = {}
        for topic, kws in self.topic_keywords.items():
            matched_kws = [kw for kw in kws if kw in text_lower]
            score = len(matched_kws)
            # Contextual weights
            if topic == "Security Alert" and ("security" in text_lower or "code" in text_lower or "verification" in text_lower):
                score += 2
            elif topic == "Finance" and features.get("financial_density", 0) > 0:
                score += 2
            elif topic == "Newsletters / Marketing" and "unsubscribe" in text_lower:
                score += 4
            elif topic == "Receipts / Orders" and ("order" in text_lower or "receipt" in text_lower or "track" in text_lower):
                score += 3
            topic_scores[topic] = score

        best_topic = max(topic_scores, key=topic_scores.get)
        if topic_scores[best_topic] > 0:
            category = best_topic
        else:
            category = "Work" if ("team" in text_lower or "meeting" in text_lower or "agenda" in text_lower) else "General"

        # If it's a confirmed threat, highlight the threat in the primary category tag or keep both
        display_category = category
        if verdict == "PHISHING":
            display_category = f"Phishing ({threat_subtype or 'Malicious'})"

        # ---------------------------------------------------------
        # 3. Action Type
        # ---------------------------------------------------------
        action_type = "FYI / Informational"
        for act, kws in self.action_rules.items():
            if any(kw in text_lower for kw in kws):
                action_type = act
                break

        if verdict == "PHISHING":
            action_type = "Action Required: Do NOT Click / Report Threat"

        # ---------------------------------------------------------
        # 4. Confidence & Uncertainty Calibration
        # ---------------------------------------------------------
        # Low confidence or borderline probability between 0.38 and 0.62 triggers the "Uncertain / Review" bucket
        confidence = abs(p_phish - 0.5) * 2.0  # 0.0 at 0.5, 1.0 at 0.0 or 1.0
        is_uncertain = (0.38 <= p_phish <= 0.62) or (confidence < 0.25)
        uncertainty_reason = None
        if is_uncertain:
            uncertainty_reason = f"Borderline ML confidence ({round(p_phish * 100)}% threat score). Manual user review recommended."

        # ---------------------------------------------------------
        # 5. Grounded TL;DR Thread Summary
        # ---------------------------------------------------------
        summary = self._generate_tldr(
            subject, body, verdict, p_phish, threat_subtype, category, action_type, signals, features
        )

        return {
            "category": category,
            "display_category": display_category,
            "threat_subtype": threat_subtype,
            "action_type": action_type,
            "confidence": round(confidence, 2),
            "is_uncertain": is_uncertain,
            "uncertainty_reason": uncertainty_reason,
            "summary": summary
        }

    def _generate_tldr(
        self,
        subject: str,
        body: str,
        verdict: str,
        p_phish: float,
        threat_subtype: Optional[str],
        category: str,
        action_type: str,
        signals: Dict[str, Any],
        nlp_features: Optional[Dict[str, float]] = None,
    ) -> str:
        """Generates a concise, signal-grounded 1-2 sentence executive TL;DR without redundant prefixes."""
        p_pct = round(p_phish * 100)
        clean_subj = (subject or "No Subject").strip()
        if len(clean_subj) > 72:
            clean_subj = clean_subj[:69].rstrip() + "..."
        feats = nlp_features or {}
        sender_domain = (signals.get("sender_domain") or "").strip()

        # Collect concrete observed risk drivers so the explanation matches what actually fired
        reasons: List[str] = []
        for sig in (signals.get("signals") or [])[:2]:
            reasons.append(sig)
        if feats.get("num_ip_urls", 0) > 0:
            reasons.append("raw IP link detected")
        if feats.get("num_shortened_urls", 0) > 0:
            reasons.append("shortened redirect link")
        if feats.get("url_typosquat", 0) > 0:
            reasons.append("lookalike or mismatched link destination")
        if feats.get("zero_width_count", 0) > 0 or feats.get("homoglyph_count", 0) > 0:
            reasons.append("hidden Unicode text obfuscation")
        if feats.get("urgency_density", 0) > 0:
            reasons.append("high-urgency language")
        if feats.get("cta_density", 0) > 0:
            reasons.append("credential/action prompt")

        reason_summary = "; ".join(reasons[:2]) if reasons else "suspicious lexical and structural phishing patterns"

        if verdict == "PHISHING":
            subtype_desc = threat_subtype or "social engineering"
            return (
                f"Flagged as {subtype_desc} ({p_pct}% risk) due to {reason_summary}. "
                "Do not click links, download attachments, or enter credentials."
            )

        if p_phish >= 0.38:
            return (
                f"Borderline {category} message ({p_pct}% risk) showing {reason_summary}. "
                f"Verify the sender independently before taking action ({action_type})."
            )

        origin_note = f" from {sender_domain}" if sender_domain else ""
        return (
            f"Legitimate {category} email{origin_note} regarding '{clean_subj}'. "
            f"No sender spoofing, malicious links, or coercion cues detected ({action_type})."
        )
