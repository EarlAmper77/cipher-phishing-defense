# End-to-End Phishing Detection Framework for Gmail

[![Framework: ML + XAI + LLM](https://img.shields.io/badge/Architecture-ML_+_XAI_+_LLM-blue.svg)]()
[![Classifier: Logistic Regression](https://img.shields.io/badge/Classifier-Logistic_Regression-violet.svg)]()
[![XAI: SHAP + LIME](https://img.shields.io/badge/Explainability-SHAP_+_LIME-cyan.svg)]()
[![LLM: Gemini AI](https://img.shields.io/badge/Enhancement-Gemini_AI-emerald.svg)]()
[![Client: Chrome Extension](https://img.shields.io/badge/Deployment-Chrome_Extension_V3-amber.svg)]()

This repository implements the end-to-end framework for real-time phishing detection in Gmail via a browser extension deployment, integrating standard Machine Learning (ML), Explainable AI (XAI), Large Language Models (LLMs), and Client-Side Deployment.

---

## 🏛 Framework Architecture & Workflow

```
+--------------------------------------------------------------------------------------------------+
|                                    GMAIL INTERFACE (CLIENT-SIDE)                                 |
|  * User Email Thread / Document Object Model (DOM) View                                          |
|  * Chrome Extension Background Script & Content Observer Ingestion                               |
+-----------------------------------------------|--------------------------------------------------+
                                                | Captured Raw Email Content (Headers, Body, URLs)
                                                v
+--------------------------------------------------------------------------------------------------+
|                     COMPONENT 1: ML-BASED PHISHING DETECTION MODULE                              |
|  +--------------------------------------------------------------------------------------------+  |
|  | Feature Extraction:                                                                        |  |
|  | 1. Text Tokenization: Sparse Term Frequency-Inverse Document Frequency (TF-IDF)            |  |
|  | 2. Custom Structural & Linguistic NLP Features: Email Headers, URL Traits, Urgency Scoring  |  |
|  +--------------------------------------------------------------------------------------------+  |
|                                               | Combined Feature Vector x in R^D                 |
|                                               v                                                  |
|  +--------------------------------------------------------------------------------------------+  |
|  | Classification Model: Logistic Regression Classifier: P(Phish | x) = sigma(w^T x + b)       |  |
|  +--------------------------------------------------------------------------------------------+  |
+-----------------------------------------------|--------------------------------------------------+
                                                | Predicted Probability & Model State
                                                v
+--------------------------------------------------------------------------------------------------+
|                        COMPONENT 2: XAI EXPLAINABILITY LAYER                                     |
|  +----------------------------------------------------+---------------------------------------+  |
|  | 1. SHAP (SHapley Additive exPlanations)            | 2. LIME (Local Interpretable Model-   |  |
|  |    Cooperative game-theoretic marginal attributions|    agnostic Explanations)             |  |
|  |    phi_i(x) across linear decision boundaries      |    Local perturbation surrogate g     |  |
|  +----------------------------------------------------+---------------------------------------+  |
+-----------------------------------------------|--------------------------------------------------+
                                                | Dual Feature Importance Scores & Attribution Vectors
                                                v
+--------------------------------------------------------------------------------------------------+
|                        COMPONENT 3: LLM ENHANCEMENT LAYER (GEMINI AI)                            |
|  * Semantic Translation: Converts raw LIME/SHAP numerical metrics into intuitive user insights   |
|  * Zero-Shot / Few-Shot Threat Detection: Uncovers complex social engineering and novel evasion  |
+-----------------------------------------------|--------------------------------------------------+
                                                | Enriched Threat Telemetry & Explanatory JSON
                                                v
+--------------------------------------------------------------------------------------------------+
|                   COMPONENT 4: DEPLOYMENT & REAL-TIME ALERTING LAYER                             |
|  * Lightweight Chrome Extension User Interface Overlay (Injected Banner & Details Modal)         |
|  * Real-time visual risk warnings and actionable security advisories rendered natively in Gmail  |
+--------------------------------------------------------------------------------------------------+
```

---

## 📂 Repository Structure

```
AGENT 2.0/
├── backend/
│   ├── main.py                 # FastAPI service serving inference, SHAP/LIME XAI, and Gemini
│   ├── detector.py             # Logistic Regression classifier + SHAP and LIME explainers
│   ├── feature_extractor.py    # TF-IDF vectorizer + custom NLP features (headers, URLs, urgency)
│   ├── sanitizer.py            # De-obfuscation & PII masking
│   ├── llm_reasoner.py         # Gemini AI layer translating SHAP/LIME into human insights
│   ├── test_pipeline.py        # Automated test verification suite
│   └── generate_icons.py       # Shield icon generator
├── extension/
│   ├── manifest.json           # Chrome Manifest V3 configuration
│   ├── background.js           # Background service worker
│   ├── content.js              # Gmail DOM observer & Shadow DOM banner / modal
│   ├── content.css             # Extension host styles
│   ├── popup/                  # Extension management popup
│   └── icons/                  # High-resolution extension shield icons
├── docs/
│   └── FRAMEWORK_ARCHITECTURE.md # Formal academic thesis paper section "A. Framework Architecture"
├── demo_dashboard.html         # Interactive web testing bench (TF-IDF + LR + SHAP/LIME + Gemini)
└── README.md
```

---

## 🚀 Quickstart & Verification

### 1. Backend Service
The FastAPI server is running locally on port 8000:
```bash
cd backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```
- API Documentation (Swagger): [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Health Endpoint: [http://127.0.0.1:8000/api/v1/health](http://127.0.0.1:8000/api/v1/health)

### 2. Run Automated Verification Tests
```bash
cd backend
python test_pipeline.py
```

### 3. Visual Interactive Bench
Open [demo_dashboard.html](file:///c:/Users/earla/OneDrive/Desktop/AGENT%202.0/AGENT%202.0/demo_dashboard.html) directly in your browser to inspect:
- Logistic Regression classification
- SHAP feature attributions tab
- LIME local perturbation tab
- Gemini AI synthesized insights and zero-shot threat assessments

### 4. Install the Chrome Extension in Gmail
1. Open Google Chrome and go to `chrome://extensions/`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select:
   `c:\Users\earla\OneDrive\Desktop\AGENT 2.0\AGENT 2.0\extension`
4. Open [Gmail](https://mail.google.com) to view the live overlay on active email threads.

---

## 📄 Academic Thesis Documentation
The complete, unabridged departmental thesis section is located in [docs/FRAMEWORK_ARCHITECTURE.md](file:///c:/Users/earla/OneDrive/Desktop/AGENT%202.0/AGENT%202.0/docs/FRAMEWORK_ARCHITECTURE.md).
