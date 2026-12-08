"""
CIPHER Chapter 4 Thesis Evaluation Script (evaluate_model.py)
-------------------------------------------------------------
Trains and evaluates the Logistic Regression phishing detection pipeline on:
  - Training Set: data/cipher_train_8000.csv (8,000 emails)
  - Testing Set:  data/cipher_test_2000.csv  (2,000 emails)

Integrates:
  1. Tier-1 Adversarial De-obfuscation & DLP Sanitization (sanitizer.py)
  2. TF-IDF Lexical Vectorization + 17 Structural/Linguistic NLP Features (feature_extractor.py)
  3. Calibrated Logistic Regression Classification (sklearn.linear_model.LogisticRegression)
  4. Dual XAI Explainability Latency Benchmarking (SHAP + LIME via detector.py)
"""

import os
import json
import time
import re
import numpy as np
import pandas as pd
from scipy.sparse import hstack, csr_matrix
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
)

from sanitizer import (
    strip_zero_width_chars,
    normalize_homoglyphs,
    sanitize_pii_for_llm,
    CREDIT_CARD_REGEX,
    SSN_REGEX,
    API_KEY_REGEX,
)
from feature_extractor import extract_features
from detector import LogisticRegressionPhishingDetector


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TRAIN_CSV = os.path.join(BASE_DIR, "data", "phishing_email_train_65989.csv")
TEST_CSV = os.path.join(BASE_DIR, "data", "phishing_email_test_16497.csv")
METRICS_JSON = os.path.join(BASE_DIR, "data", "evaluation_metrics.json")


def preprocess_and_extract(df: pd.DataFrame):
    """
    Runs Tier-1 Sanitization (zero-width stripping, homoglyph normalization, DLP PII detection)
    and extracts the 17 custom NLP structural/linguistic/evasion features for each email.
    """
    cleaned_texts = []
    nlp_feature_rows = []
    feature_names = None

    zw_emails = 0
    zw_total_chars = 0
    hg_emails = 0
    hg_total_chars = 0
    pii_emails = 0
    ssn_redactions = 0
    cc_redactions = 0
    apikey_redactions = 0

    t0 = time.perf_counter()

    for raw_text in df["email_text"].fillna("").astype(str):
        # Count PII artifacts prior to DLP masking
        ssn_hits = len(SSN_REGEX.findall(raw_text))
        cc_hits = len(CREDIT_CARD_REGEX.findall(raw_text))
        key_hits = len(API_KEY_REGEX.findall(raw_text))
        if ssn_hits + cc_hits + key_hits > 0:
            pii_emails += 1
            ssn_redactions += ssn_hits
            cc_redactions += cc_hits
            apikey_redactions += key_hits

        # 1. Strip zero-width evasion characters
        no_zw, zw_count = strip_zero_width_chars(raw_text)
        if zw_count > 0:
            zw_emails += 1
            zw_total_chars += zw_count

        # 2. Normalize Cyrillic/Greek homoglyphs
        norm_text, hg_count = normalize_homoglyphs(no_zw)
        if hg_count > 0:
            hg_emails += 1
            hg_total_chars += hg_count

        # 3. Ephemeral DLP redaction for LLM dispatch verification
        _ = sanitize_pii_for_llm(norm_text)

        cleaned_texts.append(norm_text)

        # 4. Extract 17 Structural, URL, Linguistic Urgency & Evasion features
        email_payload = {
            "subject": "",
            "body": norm_text,
            "sender": "",
            "reply_to": "",
            "display_name": "",
            "urls": [],
            "html": "",
        }
        telemetry = {
            "zero_width_characters_detected": zw_count,
            "homoglyphs_detected": hg_count,
        }
        feats_dict, f_names = extract_features(email_payload, telemetry)
        if feature_names is None:
            feature_names = f_names
        nlp_feature_rows.append([feats_dict[k] for k in feature_names])

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    nlp_matrix = np.array(nlp_feature_rows, dtype=np.float64)

    telemetry_summary = {
        "total_emails": len(df),
        "zero_width_emails_detected": zw_emails,
        "zero_width_chars_stripped": zw_total_chars,
        "homoglyph_emails_detected": hg_emails,
        "homoglyph_chars_normalized": hg_total_chars,
        "pii_emails_redacted": pii_emails,
        "ssn_redactions": ssn_redactions,
        "credit_card_redactions": cc_redactions,
        "api_key_redactions": apikey_redactions,
        "total_preprocess_ms": round(elapsed_ms, 2),
        "mean_preprocess_ms_per_email": round(elapsed_ms / max(1, len(df)), 4),
    }

    return cleaned_texts, nlp_matrix, feature_names, telemetry_summary


def main():
    print("=" * 80)
    print("CIPHER THESIS EVALUATION PIPELINE (CHAPTER 4 RESULTS GENERATOR)")
    print("Model: TF-IDF + 17 Structural/Adversarial NLP Features + Logistic Regression")
    print("=" * 80)

    if not os.path.exists(TRAIN_CSV) or not os.path.exists(TEST_CSV):
        raise FileNotFoundError(
            f"Missing dataset files in {os.path.join(BASE_DIR, 'data')}. "
            f"Expected {os.path.basename(TRAIN_CSV)} and {os.path.basename(TEST_CSV)}."
        )

    train_df = pd.read_csv(TRAIN_CSV)
    test_df = pd.read_csv(TEST_CSV)

    y_train = train_df["label"].astype(int).values
    y_test = test_df["label"].astype(int).values

    print(f"\n[1] DATASET INVENTORY")
    print(f"    Training Set ({os.path.basename(TRAIN_CSV)}): {len(train_df):,} emails "
          f"(Benign: {int((y_train == 0).sum()):,}, Phishing: {int((y_train == 1).sum()):,})")
    print(f"    Testing Set  ({os.path.basename(TEST_CSV)}):  {len(test_df):,} emails "
          f"(Benign: {int((y_test == 0).sum()):,}, Phishing: {int((y_test == 1).sum()):,})")

    # 2. Tier-1 Sanitization & Feature Extraction
    print(f"\n[2] RUNNING TIER-1 DE-OBFUSCATION, DLP SANITIZATION & FEATURE EXTRACTION...")
    train_texts, X_train_nlp, nlp_names, train_tel = preprocess_and_extract(train_df)
    test_texts, X_test_nlp, _, test_tel = preprocess_and_extract(test_df)

    # 3. TF-IDF Vectorization
    t_vec0 = time.perf_counter()
    tfidf = TfidfVectorizer(
        max_features=3000,
        ngram_range=(1, 2),
        stop_words="english",
        sublinear_tf=True,
    )
    X_train_tfidf = tfidf.fit_transform(train_texts)
    t_vec_train_ms = (time.perf_counter() - t_vec0) * 1000.0

    t_vec_test0 = time.perf_counter()
    X_test_tfidf = tfidf.transform(test_texts)
    t_vec_test_ms = (time.perf_counter() - t_vec_test0) * 1000.0

    # Combine TF-IDF sparse matrix with dense 17 NLP features
    X_train_full = hstack([X_train_tfidf, csr_matrix(X_train_nlp)])
    X_test_full = hstack([X_test_tfidf, csr_matrix(X_test_nlp)])

    # 4. Train Logistic Regression Classifier on training set
    print(f"\n[3] TRAINING LOGISTIC REGRESSION MODEL ON {len(train_df):,}-EMAIL TRAINING SET...")
    t_train0 = time.perf_counter()
    clf = LogisticRegression(max_iter=1000, C=1.0, solver="lbfgs", random_state=42)
    clf.fit(X_train_full, y_train)
    train_fit_ms = (time.perf_counter() - t_train0) * 1000.0

    # 5. Evaluate on Test Set
    print(f"[4] EVALUATING MODEL AGAINST {len(test_df):,}-EMAIL TEST SET...")
    t_inf0 = time.perf_counter()
    y_pred = clf.predict(X_test_full)
    y_prob = clf.predict_proba(X_test_full)[:, 1]
    inf_total_ms = (time.perf_counter() - t_inf0) * 1000.0
    mean_inf_ms = inf_total_ms / len(test_df)

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc_auc = roc_auc_score(y_test, y_prob)

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0

    # Train accuracy for overfitting check
    y_train_pred = clf.predict(X_train_full)
    train_acc = accuracy_score(y_train, y_train_pred)

    # 6. Benchmark Dual XAI (SHAP + LIME) Latency on sample instances via detector.py
    detector = LogisticRegressionPhishingDetector()
    xai_latencies = []
    for sample_text in test_texts[:50]:
        t_xai0 = time.perf_counter()
        sample_payload = {"subject": "", "body": sample_text, "sender": "", "reply_to": "", "display_name": "", "urls": []}
        feats, _ = extract_features(sample_payload, {"zero_width_characters_detected": 0, "homoglyphs_detected": 0})
        _ = detector.predict_and_explain(sample_text, feats, email_metadata=sample_payload)
        xai_latencies.append((time.perf_counter() - t_xai0) * 1000.0)
    mean_xai_ms = float(np.mean(xai_latencies))

    # Print Full Chapter 4 Thesis Report
    n_test = len(test_df)
    n_test_benign = int((y_test == 0).sum())
    n_test_phish = int((y_test == 1).sum())
    print("\n" + "=" * 80)
    print(f"CHAPTER 4 FINAL RESULTS: CLASSIFICATION & SYSTEM METRICS (N = {n_test:,} TEST SET)")
    print("=" * 80)
    print(f"  Accuracy:                     {acc * 100:.2f}%  ({acc:.4f})")
    print(f"  Precision (Positive Pred.):   {prec * 100:.2f}%  ({prec:.4f})")
    print(f"  Recall / Sensitivity (TPR):   {rec * 100:.2f}%  ({rec:.4f})")
    print(f"  F1-Score:                     {f1 * 100:.2f}%  ({f1:.4f})")
    print(f"  ROC-AUC Score:                {roc_auc:.4f}  ({roc_auc * 100:.2f}%)")
    print(f"  Specificity (True Neg. Rate): {specificity * 100:.2f}%  ({specificity:.4f})")
    print(f"  False Positive Rate (FPR):    {fpr * 100:.2f}%  ({fpr:.4f})")
    print(f"  False Negative Rate (FNR):    {fnr * 100:.2f}%  ({fnr:.4f})")
    print(f"  Training Set Accuracy:        {train_acc * 100:.2f}%  ({train_acc:.4f})")

    print("\n" + "-" * 80)
    print(f"CONFUSION MATRIX ({n_test:,} HELD-OUT TEST EMAILS: {n_test_benign:,} BENIGN, {n_test_phish:,} PHISHING)")
    print("-" * 80)
    print(f"  True Positives  (TP - Phishing Correctly Flagged): {tp:6d} / {n_test_phish:,}")
    print(f"  True Negatives  (TN - Benign Correctly Allowed):   {tn:6d} / {n_test_benign:,}")
    print(f"  False Positives (FP - Benign Flagged as Phishing): {fp:6d} / {n_test_benign:,}")
    print(f"  False Negatives (FN - Missed Phishing Emails):     {fn:6d} / {n_test_phish:,}")

    print("\n" + "-" * 80)
    print("TIER-1 ADVERSARIAL DE-OBFUSCATION & DLP PRIVACY GATEWAY TELEMETRY")
    print("-" * 80)
    total_zw_emails = train_tel["zero_width_emails_detected"] + test_tel["zero_width_emails_detected"]
    total_zw_chars = train_tel["zero_width_chars_stripped"] + test_tel["zero_width_chars_stripped"]
    total_hg_emails = train_tel["homoglyph_emails_detected"] + test_tel["homoglyph_emails_detected"]
    total_hg_chars = train_tel["homoglyph_chars_normalized"] + test_tel["homoglyph_chars_normalized"]
    total_pii_emails = train_tel["pii_emails_redacted"] + test_tel["pii_emails_redacted"]
    total_corpus = len(train_df) + len(test_df)
    print(f"  Zero-Width Evasion Emails Restored ({total_corpus:,} Corpus):   {total_zw_emails:,} emails ({total_zw_chars:,} hidden chars stripped)")
    print(f"  Zero-Width Evasion Emails in Test Set ({len(test_df):,} Set):    {test_tel['zero_width_emails_detected']:,} emails ({test_tel['zero_width_chars_stripped']:,} hidden chars stripped)")
    print(f"  Homoglyph Spoofing Emails Normalized ({total_corpus:,} Corpus): {total_hg_emails:,} emails ({total_hg_chars:,} confusable chars mapped)")
    print(f"  Homoglyph Spoofing Emails in Test Set ({len(test_df):,} Set):    {test_tel['homoglyph_emails_detected']:,} emails ({test_tel['homoglyph_chars_normalized']:,} confusable chars mapped)")
    print(f"  PII-Bearing Emails Redacted by DLP ({total_corpus:,} Corpus):   {total_pii_emails:,} emails "
          f"(SSNs: {train_tel['ssn_redactions'] + test_tel['ssn_redactions']:,}, "
          f"Cards: {train_tel['credit_card_redactions'] + test_tel['credit_card_redactions']:,}, "
          f"API Keys: {train_tel['api_key_redactions'] + test_tel['api_key_redactions']:,})")

    print("\n" + "-" * 80)
    print("COMPUTATIONAL EFFICIENCY & RUNTIME LATENCY BENCHMARKS")
    print("-" * 80)
    mean_tfidf_ms = t_vec_test_ms / len(test_df)
    mean_total_local_ms = test_tel["mean_preprocess_ms_per_email"] + mean_tfidf_ms + mean_inf_ms
    print(f"  {len(train_df):,}-Email Model Training Time:                  {train_fit_ms:.2f} ms")
    print(f"  Sanitization + 17 NLP Feature Extraction Latency:  {test_tel['mean_preprocess_ms_per_email']:.4f} ms / email")
    print(f"  TF-IDF Vectorization Latency:                      {mean_tfidf_ms:.4f} ms / email")
    print(f"  Logistic Regression Inference Latency:             {mean_inf_ms:.4f} ms / email")
    print(f"  Total Classification Pipeline Latency (No XAI):    {mean_total_local_ms:.4f} ms / email")
    print(f"  Full Local Pipeline + Dual XAI (SHAP + LIME):      {mean_xai_ms:.2f} ms / email")

    print("\n" + "-" * 80)
    print("SCIKIT-LEARN CLASSIFICATION REPORT")
    print("-" * 80)
    print(classification_report(y_test, y_pred, target_names=["Benign (0)", "Phishing (1)"], digits=4))

    # 7. Section 4.2.2: Dual Explainability (XAI) Evaluation across Threat Subtypes (Table 4.2)
    print("-" * 80)
    print("SECTION 4.2.2: DUAL EXPLAINABILITY (XAI) EVALUATION ACROSS THREAT SUBTYPES (TABLE 4.2)")
    print("-" * 80)
    table_4_2_cases = [
        {
            "snippet": "Urgent: Your PayPal account is suspended. Click here to verify identity.",
            "sender": "alert@paypal-support.icu",
            "urls": [{"href": "http://paypal-support.icu/verify"}],
        },
        {
            "snippet": "Please process this overdue wire transfer invoice immediately to our new bank.",
            "sender": "billing@vendor-update.xyz",
            "reply_to": "wire@external-bank.ru",
            "urls": [],
        },
        {
            "snippet": "Project agenda scheduled for tomorrow at 2 PM in the main conference room.",
            "sender": "colleague@company.com",
            "urls": [],
        },
        {
            "snippet": "Your Amazon order #402-991 has shipped. Track your package delivery status.",
            "sender": "shipment-tracking@amazon.com",
            "urls": [],
        },
    ]

    table_4_2_results = []
    for case in table_4_2_cases:
        payload = {
            "subject": "",
            "body": case["snippet"],
            "sender": case.get("sender", ""),
            "reply_to": case.get("reply_to", ""),
            "display_name": "",
            "urls": case.get("urls", []),
        }
        feats, _ = extract_features(payload, {"zero_width_characters_detected": 0, "homoglyphs_detected": 0})
        res = detector.predict_and_explain(case["snippet"], feats, email_metadata=payload)
        lime_top3 = ", ".join(d["label"].replace('"', '') for d in res["lime"]["top_drivers"][:3])
        shap_top3 = ", ".join(d["label"].replace('"', '') for d in res["shap"]["top_drivers"][:3])
        verdict_subtype = (
            f"Phishing ({res['threat_subtype']})"
            if res["verdict"] == "PHISHING"
            else f"Safe ({res['category']})"
        )
        print(f"  Snippet: \"{case['snippet']}\"")
        print(f"    -> Verdict & Subtype: {verdict_subtype}")
        print(f"    -> Top LIME Word Attributions: {lime_top3}")
        print(f"    -> Top SHAP Structural Drivers: {shap_top3}\n")
        table_4_2_results.append({
            "snippet": case["snippet"],
            "verdict_and_subtype": verdict_subtype,
            "top_lime_word_attributions": lime_top3,
            "top_shap_structural_drivers": shap_top3,
        })

    print("=" * 80)

    summary_payload = {
        "dataset": {
            "train_rows": int(len(train_df)),
            "test_rows": int(len(test_df)),
            "train_benign": int((y_train == 0).sum()),
            "train_phishing": int((y_train == 1).sum()),
            "test_benign": int((y_test == 0).sum()),
            "test_phishing": int((y_test == 1).sum()),
        },
        "metrics": {
            "accuracy": round(float(acc), 4),
            "accuracy_pct": round(float(acc * 100), 2),
            "precision": round(float(prec), 4),
            "precision_pct": round(float(prec * 100), 2),
            "recall": round(float(rec), 4),
            "recall_pct": round(float(rec * 100), 2),
            "f1_score": round(float(f1), 4),
            "f1_score_pct": round(float(f1 * 100), 2),
            "roc_auc": round(float(roc_auc), 4),
            "specificity": round(float(specificity), 4),
            "specificity_pct": round(float(specificity * 100), 2),
            "fpr": round(float(fpr), 4),
            "fpr_pct": round(float(fpr * 100), 2),
            "fnr": round(float(fnr), 4),
            "fnr_pct": round(float(fnr * 100), 2),
            "train_accuracy_pct": round(float(train_acc * 100), 2),
        },
        "confusion_matrix": {
            "true_positives_tp": int(tp),
            "true_negatives_tn": int(tn),
            "false_positives_fp": int(fp),
            "false_negatives_fn": int(fn),
        },
        "adversarial_and_dlp_telemetry": {
            "corpus_zero_width_emails": int(total_zw_emails),
            "corpus_zero_width_chars": int(total_zw_chars),
            "corpus_homoglyph_emails": int(total_hg_emails),
            "corpus_homoglyph_chars": int(total_hg_chars),
            "corpus_pii_emails_redacted": int(total_pii_emails),
            "test_zero_width_emails": int(test_tel["zero_width_emails_detected"]),
            "test_homoglyph_emails": int(test_tel["homoglyph_emails_detected"]),
            "test_pii_emails_redacted": int(test_tel["pii_emails_redacted"]),
        },
        "latency_ms": {
            "training_fit_ms": round(float(train_fit_ms), 2),
            "preprocess_and_nlp_ms_per_email": round(float(test_tel["mean_preprocess_ms_per_email"]), 4),
            "tfidf_ms_per_email": round(float(mean_tfidf_ms), 4),
            "logistic_regression_inference_ms_per_email": round(float(mean_inf_ms), 4),
            "total_classification_ms_per_email": round(float(mean_total_local_ms), 4),
            "full_pipeline_with_shap_lime_ms_per_email": round(float(mean_xai_ms), 2),
        },
        "table_4_2_xai_evaluation": table_4_2_results,
    }

    with open(METRICS_JSON, "w", encoding="utf-8") as f:
        json.dump(summary_payload, f, indent=2)
    print(f"Saved structured metrics to: {METRICS_JSON}")


if __name__ == "__main__":
    main()
