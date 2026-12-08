"""
CIPHER Baseline vs. Hybrid Model Comparison Script (compare_models.py)
----------------------------------------------------------------------
Evaluates and compares standard TF-IDF baselines against the CIPHER Hybrid Model
on the exact same 80/20 dataset partition:
  - Training Set: data/cipher_train_8000.csv (8,000 emails)
  - Testing Set:  data/cipher_test_2000.csv  (2,000 emails)

Models Evaluated:
  1. Standard Default TF-IDF: Raw text -> TfidfVectorizer(stop_words="english") -> LogisticRegression
  2. Matched TF-IDF Only:     Raw text -> TfidfVectorizer(3,000 1-2 n-grams, sublinear_tf=True) -> LogisticRegression
  3. CIPHER Hybrid Model:     Tier-1 De-Obfuscation (zero-width + homoglyphs) ->
                              TF-IDF (3,000 1-2 n-grams) + 17 Cybersecurity/NLP Features -> LogisticRegression

Also runs an Unseen Adversarial Obfuscation Stress Test (injecting zero-width chars
and Cyrillic homoglyphs into test-set emails without retraining) to measure resilience
against evasion attacks. Saves all results to data/model_comparison.json.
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
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
)

from sanitizer import strip_zero_width_chars, normalize_homoglyphs
from feature_extractor import extract_features


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TRAIN_CSV = os.path.join(BASE_DIR, "data", "phishing_email_train_65989.csv")
TEST_CSV = os.path.join(BASE_DIR, "data", "phishing_email_test_16497.csv")
OUTPUT_JSON = os.path.join(BASE_DIR, "data", "model_comparison.json")

# Reverse homoglyph map (Latin -> Cyrillic lookalikes) for adversarial stress testing
ADV_HOMOGLYPH_MAP = str.maketrans({"a": "а", "e": "е", "o": "о", "c": "с", "p": "р"})


def obfuscate_text_adversarially(text: str) -> str:
    """
    Simulates an unseen adversarial attacker obfuscating email text with:
      1. Zero-width space insertion inside alphabetic words (breaks standard tokenization)
      2. Cyrillic homoglyph substitution (breaks standard ASCII TF-IDF vocabulary matching)
    """
    def _obf_word(m):
        w = m.group(0)
        if len(w) >= 4:
            mid = len(w) // 2
            w = w[:mid] + "\u200B" + w[mid:]
        return w.translate(ADV_HOMOGLYPH_MAP)

    return re.sub(r"[A-Za-z]{4,}", _obf_word, text)


def compute_metrics(y_true, y_pred, y_prob):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    auc = roc_auc_score(y_true, y_prob)
    spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "accuracy_pct": round(float(acc * 100), 2),
        "precision_pct": round(float(prec * 100), 2),
        "recall_pct": round(float(rec * 100), 2),
        "f1_score_pct": round(float(f1 * 100), 2),
        "roc_auc": round(float(auc), 4),
        "specificity_pct": round(float(spec * 100), 2),
        "fpr_pct": round(float(fpr * 100), 2),
        "fnr_pct": round(float(fnr * 100), 2),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
    }


def preprocess_hybrid_texts(texts):
    cleaned_texts = []
    nlp_rows = []
    feature_names = None

    t0 = time.perf_counter()
    for raw_text in texts:
        no_zw, zw_count = strip_zero_width_chars(raw_text)
        norm_text, hg_count = normalize_homoglyphs(no_zw)
        cleaned_texts.append(norm_text)

        payload = {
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
        feats_dict, f_names = extract_features(payload, telemetry)
        if feature_names is None:
            feature_names = f_names
        nlp_rows.append([feats_dict[k] for k in feature_names])

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return cleaned_texts, np.array(nlp_rows, dtype=np.float64), elapsed_ms


def main():
    if not os.path.exists(TRAIN_CSV) or not os.path.exists(TEST_CSV):
        raise FileNotFoundError(
            f"Missing dataset files in {os.path.join(BASE_DIR, 'data')}."
        )

    train_df = pd.read_csv(TRAIN_CSV)
    test_df = pd.read_csv(TEST_CSV)

    raw_train_texts = train_df["email_text"].fillna("").astype(str).tolist()
    raw_test_texts = test_df["email_text"].fillna("").astype(str).tolist()
    y_train = train_df["label"].astype(int).values
    y_test = test_df["label"].astype(int).values

    # Build adversarial stress-test version of the held-out test set (phishing emails obfuscated)
    adv_test_texts = [
        obfuscate_text_adversarially(txt) if lbl == 1 else txt
        for txt, lbl in zip(raw_test_texts, y_test)
    ]

    # ------------------------------------------------------------------
    # MODEL 1: Standard Default TF-IDF + Logistic Regression
    # ------------------------------------------------------------------
    default_tfidf = TfidfVectorizer(stop_words="english")
    X_train_def = default_tfidf.fit_transform(raw_train_texts)
    t0 = time.perf_counter()
    X_test_def = default_tfidf.transform(raw_test_texts)
    def_vec_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    def_clf = LogisticRegression(max_iter=1000, C=1.0, solver="lbfgs", random_state=42)
    def_clf.fit(X_train_def, y_train)
    def_fit_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    y_pred_def = def_clf.predict(X_test_def)
    y_prob_def = def_clf.predict_proba(X_test_def)[:, 1]
    def_inf_ms = (time.perf_counter() - t0) * 1000.0

    def_metrics = compute_metrics(y_test, y_pred_def, y_prob_def)
    def_metrics["train_fit_ms"] = round(def_fit_ms, 2)
    def_metrics["mean_pipeline_ms_per_email"] = round((def_vec_ms + def_inf_ms) / len(test_df), 4)
    def_metrics["feature_count"] = int(X_train_def.shape[1])

    X_adv_def = default_tfidf.transform(adv_test_texts)
    def_adv_metrics = compute_metrics(y_test, def_clf.predict(X_adv_def), def_clf.predict_proba(X_adv_def)[:, 1])

    # ------------------------------------------------------------------
    # MODEL 2: Matched TF-IDF Only (3,000 1-2 n-grams, No Tier-1 / No 17 NLP)
    # ------------------------------------------------------------------
    matched_tfidf = TfidfVectorizer(
        max_features=3000,
        ngram_range=(1, 2),
        stop_words="english",
        sublinear_tf=True,
    )
    X_train_mat = matched_tfidf.fit_transform(raw_train_texts)
    t0 = time.perf_counter()
    X_test_mat = matched_tfidf.transform(raw_test_texts)
    mat_vec_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    mat_clf = LogisticRegression(max_iter=1000, C=1.0, solver="lbfgs", random_state=42)
    mat_clf.fit(X_train_mat, y_train)
    mat_fit_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    y_pred_mat = mat_clf.predict(X_test_mat)
    y_prob_mat = mat_clf.predict_proba(X_test_mat)[:, 1]
    mat_inf_ms = (time.perf_counter() - t0) * 1000.0

    mat_metrics = compute_metrics(y_test, y_pred_mat, y_prob_mat)
    mat_metrics["train_fit_ms"] = round(mat_fit_ms, 2)
    mat_metrics["mean_pipeline_ms_per_email"] = round((mat_vec_ms + mat_inf_ms) / len(test_df), 4)
    mat_metrics["feature_count"] = int(X_train_mat.shape[1])

    X_adv_mat = matched_tfidf.transform(adv_test_texts)
    mat_adv_metrics = compute_metrics(y_test, mat_clf.predict(X_adv_mat), mat_clf.predict_proba(X_adv_mat)[:, 1])

    # ------------------------------------------------------------------
    # MODEL 3: CIPHER Hybrid (Tier-1 De-Obfuscation + TF-IDF + 17 NLP)
    # ------------------------------------------------------------------
    train_clean, X_train_nlp, _ = preprocess_hybrid_texts(raw_train_texts)
    test_clean, X_test_nlp, test_pre_ms = preprocess_hybrid_texts(raw_test_texts)

    hybrid_tfidf = TfidfVectorizer(
        max_features=3000,
        ngram_range=(1, 2),
        stop_words="english",
        sublinear_tf=True,
    )
    X_train_hyb_tfidf = hybrid_tfidf.fit_transform(train_clean)
    t0 = time.perf_counter()
    X_test_hyb_tfidf = hybrid_tfidf.transform(test_clean)
    hyb_vec_ms = (time.perf_counter() - t0) * 1000.0

    # Scale the 17 NLP features to [0, 1] (fit on training set only) to match TF-IDF L2 scale
    nlp_scaler = MinMaxScaler()
    X_train_nlp_scaled = nlp_scaler.fit_transform(X_train_nlp)
    X_test_nlp_scaled = nlp_scaler.transform(X_test_nlp)

    X_train_hyb = hstack([X_train_hyb_tfidf, csr_matrix(X_train_nlp_scaled)])
    X_test_hyb = hstack([X_test_hyb_tfidf, csr_matrix(X_test_nlp_scaled)])

    t0 = time.perf_counter()
    hyb_clf = LogisticRegression(max_iter=1000, C=1.0, solver="lbfgs", random_state=42)
    hyb_clf.fit(X_train_hyb, y_train)
    hyb_fit_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    y_pred_hyb = hyb_clf.predict(X_test_hyb)
    y_prob_hyb = hyb_clf.predict_proba(X_test_hyb)[:, 1]
    hyb_inf_ms = (time.perf_counter() - t0) * 1000.0

    hyb_metrics = compute_metrics(y_test, y_pred_hyb, y_prob_hyb)
    hyb_metrics["train_fit_ms"] = round(hyb_fit_ms, 2)
    hyb_metrics["mean_pipeline_ms_per_email"] = round((test_pre_ms + hyb_vec_ms + hyb_inf_ms) / len(test_df), 4)
    hyb_metrics["feature_count"] = int(X_train_hyb.shape[1])

    adv_clean, X_adv_nlp, _ = preprocess_hybrid_texts(adv_test_texts)
    X_adv_nlp_scaled = nlp_scaler.transform(X_adv_nlp)
    X_adv_hyb = hstack([hybrid_tfidf.transform(adv_clean), csr_matrix(X_adv_nlp_scaled)])
    hyb_adv_metrics = compute_metrics(y_test, hyb_clf.predict(X_adv_hyb), hyb_clf.predict_proba(X_adv_hyb)[:, 1])

    # ------------------------------------------------------------------
    # Print Comparison Tables
    # ------------------------------------------------------------------
    print("=" * 96)
    print(f"TABLE A: STANDARD TEST SET COMPARISON ({os.path.basename(TEST_CSV)}, N = {len(test_df):,})")
    print("=" * 96)
    print(f"{'Metric':<25} | {'Default TF-IDF':>18} | {'Matched TF-IDF':>18} | {'CIPHER Hybrid':>18}")
    print("-" * 96)
    table_a = [
        ("Features Used", f"{def_metrics['feature_count']:,}", f"{mat_metrics['feature_count']:,}", f"{hyb_metrics['feature_count']:,}"),
        ("Accuracy (%)", f"{def_metrics['accuracy_pct']:.2f}%", f"{mat_metrics['accuracy_pct']:.2f}%", f"{hyb_metrics['accuracy_pct']:.2f}%"),
        ("Precision (%)", f"{def_metrics['precision_pct']:.2f}%", f"{mat_metrics['precision_pct']:.2f}%", f"{hyb_metrics['precision_pct']:.2f}%"),
        ("Recall / TPR (%)", f"{def_metrics['recall_pct']:.2f}%", f"{mat_metrics['recall_pct']:.2f}%", f"{hyb_metrics['recall_pct']:.2f}%"),
        ("F1-Score (%)", f"{def_metrics['f1_score_pct']:.2f}%", f"{mat_metrics['f1_score_pct']:.2f}%", f"{hyb_metrics['f1_score_pct']:.2f}%"),
        ("ROC-AUC", f"{def_metrics['roc_auc']:.4f}", f"{mat_metrics['roc_auc']:.4f}", f"{hyb_metrics['roc_auc']:.4f}"),
        ("Specificity (%)", f"{def_metrics['specificity_pct']:.2f}%", f"{mat_metrics['specificity_pct']:.2f}%", f"{hyb_metrics['specificity_pct']:.2f}%"),
        ("FPR / FNR (%)", f"{def_metrics['fpr_pct']:.2f}% / {def_metrics['fnr_pct']:.2f}%", f"{mat_metrics['fpr_pct']:.2f}% / {mat_metrics['fnr_pct']:.2f}%", f"{hyb_metrics['fpr_pct']:.2f}% / {hyb_metrics['fnr_pct']:.2f}%"),
        ("TP / TN / FP / FN", f"{def_metrics['tp']}/{def_metrics['tn']}/{def_metrics['fp']}/{def_metrics['fn']}", f"{mat_metrics['tp']}/{mat_metrics['tn']}/{mat_metrics['fp']}/{mat_metrics['fn']}", f"{hyb_metrics['tp']}/{hyb_metrics['tn']}/{hyb_metrics['fp']}/{hyb_metrics['fn']}"),
        ("Latency / Email (ms)", f"{def_metrics['mean_pipeline_ms_per_email']:.4f}", f"{mat_metrics['mean_pipeline_ms_per_email']:.4f}", f"{hyb_metrics['mean_pipeline_ms_per_email']:.4f}"),
    ]
    for name, d_v, m_v, h_v in table_a:
        print(f"{name:<25} | {d_v:>18} | {m_v:>18} | {h_v:>18}")

    n_test_phish = int((y_test == 1).sum())
    print("\n" + "=" * 96)
    print(f"TABLE B: UNSEEN ADVERSARIAL OBFUSCATION STRESS TEST (Zero-Width + Cyrillic Homoglyphs, N = {len(test_df):,})")
    print("=" * 96)
    print(f"{'Metric':<25} | {'Default TF-IDF':>18} | {'Matched TF-IDF':>18} | {'CIPHER Hybrid':>18}")
    print("-" * 96)
    table_b = [
        ("Accuracy (%)", f"{def_adv_metrics['accuracy_pct']:.2f}%", f"{mat_adv_metrics['accuracy_pct']:.2f}%", f"{hyb_adv_metrics['accuracy_pct']:.2f}%"),
        ("Precision (%)", f"{def_adv_metrics['precision_pct']:.2f}%", f"{mat_adv_metrics['precision_pct']:.2f}%", f"{hyb_adv_metrics['precision_pct']:.2f}%"),
        ("Recall / TPR (%)", f"{def_adv_metrics['recall_pct']:.2f}%", f"{mat_adv_metrics['recall_pct']:.2f}%", f"{hyb_adv_metrics['recall_pct']:.2f}%"),
        ("F1-Score (%)", f"{def_adv_metrics['f1_score_pct']:.2f}%", f"{mat_adv_metrics['f1_score_pct']:.2f}%", f"{hyb_adv_metrics['f1_score_pct']:.2f}%"),
        ("ROC-AUC", f"{def_adv_metrics['roc_auc']:.4f}", f"{mat_adv_metrics['roc_auc']:.4f}", f"{hyb_adv_metrics['roc_auc']:.4f}"),
        ("Missed Phishing (FN)", f"{def_adv_metrics['fn']:,} / {n_test_phish:,}", f"{mat_adv_metrics['fn']:,} / {n_test_phish:,}", f"{hyb_adv_metrics['fn']:,} / {n_test_phish:,}"),
    ]
    for name, d_v, m_v, h_v in table_b:
        print(f"{name:<25} | {d_v:>18} | {m_v:>18} | {h_v:>18}")

    print("\n" + "-" * 96)
    print("DEFAULT STANDARD TF-IDF — CLASSIFICATION REPORT (Standard Test Set)")
    print("-" * 96)
    print(classification_report(y_test, y_pred_def, target_names=["Benign (0)", "Phishing (1)"], digits=4))

    print("-" * 96)
    print("CIPHER HYBRID MODEL — CLASSIFICATION REPORT (Standard Test Set)")
    print("-" * 96)
    print(classification_report(y_test, y_pred_hyb, target_names=["Benign (0)", "Phishing (1)"], digits=4))

    output = {
        "dataset": {
            "train_rows": int(len(train_df)),
            "test_rows": int(len(test_df)),
            "test_benign": int((y_test == 0).sum()),
            "test_phishing": int((y_test == 1).sum()),
        },
        "standard_test_set": {
            "default_tfidf_baseline": def_metrics,
            "matched_tfidf_only": mat_metrics,
            "cipher_hybrid_model": hyb_metrics,
        },
        "adversarial_obfuscation_stress_test": {
            "default_tfidf_baseline": def_adv_metrics,
            "matched_tfidf_only": mat_adv_metrics,
            "cipher_hybrid_model": hyb_adv_metrics,
        },
    }
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)
    print(f"Saved comparison metrics to: {OUTPUT_JSON}")


if __name__ == "__main__":
    main()
