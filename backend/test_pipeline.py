"""
Automated Verification Suite for Phishing Detection Framework.
Tests the exact pipeline:
- Email Ingestion
- Component 1: TF-IDF + Custom NLP features + Logistic Regression
- Component 2: Dual XAI Layer (SHAP and LIME)
- Component 3: LLM Enhancement Layer (Gemini AI translation & zero-shot detection)
- Component 4: Extension alert generation
"""

import time
import json
from sanitizer import deobfuscate_email
from feature_extractor import extract_features
from detector import LogisticRegressionPhishingDetector
from llm_reasoner import LLMEnhancementLayer


def run_tests():
    print("=" * 75)
    print("TEST SUITE: GMAIL PHISHING DETECTION WITH TF-IDF, LOGISTIC REGRESSION,")
    print("            SHAP + LIME EXPLAINABILITY, AND GEMINI AI ENHANCEMENT")
    print("=" * 75)

    detector = LogisticRegressionPhishingDetector()
    enhancer = LLMEnhancementLayer()

    test_emails = [
        {
            "name": "TEST 1: Credential Harvester (Adversarial Phishing)",
            "payload": {
                "subject": "URGENT: Your account has been suspended due to unauthorized access",
                "sender": "service-security@paypal-support-alert.xyz",
                "display_name": "PayPal Support Team",
                "reply_to": "attacker-drop@mail.ru",
                "body": "Dear customer,\n\nWe detected unauthorized login attempts. Your account will be suspended within 24 hours unless you verify your password immediately.",
                "urls": [{"href": "http://194.26.29.11/paypal/login.php", "text": "Verify Account Now"}]
            }
        },
        {
            "name": "TEST 2: Legitimate Internal Corporate Communication",
            "payload": {
                "subject": "Q3 Engineering All-Hands Meeting Agenda",
                "sender": "sarah.jenkins@company.com",
                "display_name": "Sarah Jenkins",
                "reply_to": "sarah.jenkins@company.com",
                "body": "Hi team, please find attached the agenda for our quarterly meeting. Review the roadmap before Tuesday.",
                "urls": [{"href": "https://drive.google.com/corp/notes", "text": "Meeting Notes"}]
            }
        },
        {
            "name": "TEST 3: Academic Benchmark (Dual-Explanation Approach: LIME vs. SHAP)",
            "payload": {
                "subject": "Unusual activity detected on your account",
                "sender": "security-alert@secure-bank-verify.com",
                "display_name": "Secure Bank Alert",
                "reply_to": "attacker-drop@secure-bank-verify.com",
                "body": "Dear Customer, We detected unusual activity on your account. Please verify your information immediately or your account will be suspended. Click here to confirm your details: http://secure-bank-verify.com",
                "urls": [{"href": "http://secure-bank-verify.com", "text": "Click here to confirm your details"}]
            }
        }
    ]

    for tc in test_emails:
        print(f"\n---> Executing: {tc['name']}")
        p = tc["payload"]

        t0 = time.perf_counter()
        # 1. Ingestion & Sanitization
        sanitized, telemetry = deobfuscate_email(p)

        # 2. Component 1: TF-IDF + NLP Features
        nlp_feats, _ = extract_features(sanitized, telemetry)
        full_text = f"{sanitized.get('subject', '')} {sanitized.get('body', '')}"

        # 3. Component 1 & 2: Logistic Regression + SHAP + LIME + Categorization
        ml_res = detector.predict_and_explain(full_text, nlp_feats, email_metadata=sanitized)

        # 4. Component 3: Gemini AI Enhancement
        llm_res = enhancer.enhance_and_explain(sanitized, ml_res)
        elapsed_ms = (time.perf_counter() - t0) * 1000

        print(f"  [+] Classifier:      {ml_res['model_type']} | P(Phish): {ml_res['p_phish']:.4f} -> {ml_res['verdict']}")
        print(f"  [+] Category:        {ml_res.get('category')} | Subtype: {ml_res.get('threat_subtype')} | Action: {ml_res.get('action_type')}")
        print(f"  [+] SHAP Top Driver: {ml_res['shap']['top_drivers'][0]['feature']} ({ml_res['shap']['top_drivers'][0]['importance']})")
        print(f"  [+] LIME Top Driver: {ml_res['lime']['top_drivers'][0]['feature']} ({ml_res['lime']['top_drivers'][0]['importance']})")
        print(f"  [+] TL;DR Summary:   {ml_res.get('summary')}")
        print(f"  [+] Gemini Insights: {llm_res['human_readable_insight']}")
        print(f"  [+] Zero-Shot Pretexting: {llm_res['zero_shot_social_engineering_tactics']}")
        print(f"  [*] E2E Execution Time: {elapsed_ms:.2f} ms")

    # TEST 4: Feedback Store & Active Learning Loop Verification
    print("\n---> Executing: TEST 4: Feedback Store & Active Learning Verification")
    from feedback_store import FeedbackStore
    fb_store = FeedbackStore()
    test_entry = fb_store.record_feedback(
        email_hash="test_sample_hash_987",
        sender="vendor@billing-update.com",
        subject="Invoice Overdue",
        original_verdict="PHISHING",
        original_category="Credential Harvesting",
        corrected_verdict="PHISHING",
        corrected_category="Invoice / Payment Fraud",
        user_notes="User corrected subtype from Credential Harvesting to Invoice Fraud"
    )
    fb_stats = fb_store.get_stats()
    print(f"  [+] Feedback Logged: ID={test_entry['email_hash']} | Overrides: {fb_stats['ai_overrides']}")
    print(f"  [+] Active Learning Matrix: {fb_stats['category_corrections']}")

    print("\n" + "=" * 75)
    print("ALL TESTS COMPLETED SUCCESSFULLY.")
    print("=" * 75)


if __name__ == "__main__":
    run_tests()
