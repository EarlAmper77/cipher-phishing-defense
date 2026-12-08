# Section A: Framework Architecture

## A. Framework Architecture

### 1. System Name & Architectural Overview

To mitigate the pervasive risk of deceptive email threats at the user endpoint, this research presents an end-to-end framework for real-time phishing detection in Gmail deployed via a client-side browser extension. The proposed framework establishes a multi-layered defense paradigm that integrates standard Machine Learning (ML), Explainable Artificial Intelligence (XAI), Large Language Models (LLMs), and client-side browser integration.

By operating directly within the Gmail web interface, the framework intercepts incoming email communications at the point of user consumption. Conventional phishing filters operate primarily as centralized, opaque boundary gateways that fail to provide transparent rationales for their classifications. In contrast, the presented architecture harmonizes statistical classification with dual-paradigm feature interpretability and generative cognitive reasoning. The core workflow bridges lightweight statistical inference—executed via Term Frequency-Inverse Document Frequency (TF-IDF) tokenization, custom Natural Language Processing (NLP) linguistic/structural indicators, and Logistic Regression—with granular feature attributions derived simultaneously from SHAP (SHapley Additive exPlanations) and LIME (Local Interpretable Model-agnostic Explanations). These quantitative interpretability metrics are subsequently synthesized by Gemini AI into intuitive natural-language explanations, ensuring that non-expert users receive both immediate classification alerts and transparent contextual insights regarding detected social engineering tactics.

---

### 2. Framework Components & Workflow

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
|  | Feature Extraction Pipeline:                                                               |  |
|  | 1. Text Tokenization: Sparse Term Frequency-Inverse Document Frequency (TF-IDF)            |  |
|  | 2. Custom Structural & Linguistic NLP Features: Email Headers, URL Traits, Urgency Scoring  |  |
|  +--------------------------------------------------------------------------------------------+  |
|                                               | Combined Dense/Sparse Feature Vector x in R^D    |
|                                               v                                                  |
|  +--------------------------------------------------------------------------------------------+  |
|  | Classification Model: Logistic Regression Classifier: P(Phish | x) = sigma(w^T x + b)       |  |
|  +--------------------------------------------------------------------------------------------+  |
+-----------------------------------------------|--------------------------------------------------+
                                                | Predicted Probability & Trained Model State
                                                v
+--------------------------------------------------------------------------------------------------+
|                        COMPONENT 2: XAI EXPLAINABILITY LAYER                                     |
|  +----------------------------------------------------+---------------------------------------+  |
|  | 1. SHAP (SHapley Additive exPlanations)            | 2. LIME (Local Interpretable Model-   |  |
|  |    Cooperative game-theoretic marginal attributions|    agnostic Explanations)             |  |
|  |    phi_i(x) across linear decision boundaries      |    Local perturbation surrogate g in G|  |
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

#### a. Email Input & Data Ingestion

The ingestion pipeline executes on the client endpoint through a Google Chrome Extension background service script integrated with an active DOM mutation observer. Upon the selection or opening of an email thread within the Gmail interface, the background script captures the full email payload directly from the active viewport. The ingested data comprises the RFC 5322 header elements (including `From:`, `To:`, `Subject:`, `Date:`, and `Reply-To:`), the complete plaintext and HTML body markup, and all embedded hyperlink representations (`<a>` anchor elements with associated destination targets). This ingested payload is staged into an isolated execution context, ensuring zero operational disruption to native Gmail rendering.

#### b. Component 1: ML-Based Phishing Detection Module

The initial analytical phase performs automated feature extraction and statistical classification across two distinct feature domains:

* **Feature Extraction Pipeline:**
  1. *TF-IDF Text Vectorization:* The unstructured lexical corpus of the email body and subject line is tokenized, lowercased, and filtered for stop-words before being mapped into a sparse vector space via Term Frequency-Inverse Document Frequency (TF-IDF):
     $$\text{TF-IDF}(t, d, D) = \text{TF}(t, d) \times \log\left(\frac{1 + |D|}{1 + |\{d \in D : t \in d\}|}\right) + 1$$
     This statistical representation captures the presence and relative significance of suspicious keyword terms (e.g., account verification, financial penalties, security compromises) calibrated against general language corpora.
  2. *Custom NLP Structural & Linguistic Features:* To capture non-lexical indicators of deception, the framework extracts a structured feature set comprising:
     * **Email Header Anomalies:** Discrepancy metrics between the visible display name and the underlying domain in the `From:` header, presence of mismatched `Reply-To:` destination domains, and suspicious top-level domain extensions (TLDs).
     * **URL Architectural Traits:** Total hyperlink count, frequency of direct IP address destinations, usage of URL shortening domains, lexical Shannon entropy of destination paths, and subdomain depth.
     * **Sentiment and Urgency Analysis:** Quantitative linguistic indicators measuring psychological pressure, imperative verbs, time-sensitive coercion (e.g., "immediate suspension within 24 hours"), and affective polarity.
* **Classification Model:** The extracted TF-IDF lexical vector and continuous NLP structural features are concatenated into a unified representation vector $\mathbf{x} \in \mathbb{R}^D$ and evaluated using a calibrated **Logistic Regression** classifier. The posterior probability of the email being phishing ($y = 1$) versus benign ($y = 0$) is evaluated through the standard logistic sigmoid function:
  $$P(y = 1 \mid \mathbf{x}) = \sigma(\mathbf{w}^T \mathbf{x} + b) = \frac{1}{1 + \exp(-(\mathbf{w}^T \mathbf{x} + b))}$$
  where $\mathbf{w}$ denotes the learned weight vector and $b$ represents the scalar intercept parameter.

#### c. Component 2: XAI Explainability Layer

To ensure complete transparency regarding the factors driving the classifier's output, Component 2 introduces a dual-method Explainable AI (XAI) layer utilizing both SHAP and LIME:

* **SHAP (SHapley Additive exPlanations):** Grounded in cooperative game theory, SHAP computes additive feature importance values $\phi_i$ that satisfy local accuracy, missingness, and consistency properties. The contribution of each feature $i$ is calculated across feature subsets $S \subseteq F \setminus \{i\}$:
  $$\phi_i(x) = \sum_{S \subseteq F \setminus \{i\}} \frac{|S|!(|F| - |S| - 1)!}{|F|!} \left[ f_x(S \cup \{i\}) - f_x(S) \right]$$
  For the linear Logistic Regression model, SHAP provides exact additive attributions where each feature's contribution corresponds directly to its impact on the log-odds of phishing.
* **LIME (Local Interpretable Model-agnostic Explanations):** Operating under an empirical perturbation scheme, LIME constructs an interpretable local surrogate model $g \in G$ in the immediate neighborhood of the target email instance $x$. By generating synthetic perturbations $z'$ weighted by an exponential distance kernel $\pi_x(z)$, LIME minimizes the surrogate fidelity loss:
  $$\xi(x) = \arg\min_{g \in G} \mathcal{L}(f, g, \pi_x) + \Omega(g)$$
  The concurrent deployment of both SHAP and LIME enables comparative verification between game-theoretic global attribution baselines and localized neighborhood perturbations, identifying which specific words, header mismatches, or URL parameters contributed most decisively toward the phishing prediction.

#### d. Component 3: LLM Enhancement Layer (Gemini AI)

While SHAP and LIME yield precise mathematical importance scores, raw numerical coefficients fail to communicate meaningful risk context to non-technical users. Component 3 integrates Gemini AI to bridge the semantic gap through targeted prompt orchestration:

* **Feature Score Translation:** The model ingests the top ranking features identified by LIME and SHAP alongside the de-identified email context. Gemini translates these quantitative metrics into intuitive, plain-language threat explanations (e.g., explaining how a high negative weight on the `From:` header domain coupled with a high positive weight on urgency keywords signals targeted executive impersonation).
* **Zero-Shot / Few-Shot Threat Detection:** Beyond passive translation, Gemini leverages few-shot prompting and broad contextual reasoning to evaluate semantic anomalies, contextual pretexting, and emerging social engineering strategies that evade traditional keyword-based TF-IDF vocabularies (such as novel business email compromise pretexts, subtle conversational coercion, and context-dependent spear-phishing narratives).

#### e. Component 4: Deployment & Real-Time Alerting

The final functional stage is delivered directly to the end-user via a lightweight Google Chrome Extension interface. Operating dynamically within the Gmail tab, the extension injects a non-intrusive UI overlay directly adjacent to the active email header. The overlay renders:

* An immediate, color-coded threat alert indicator reflecting the predicted class (Benign vs. Phishing) and associated confidence percentage.
* An interactive breakdown drawer that presents the human-readable explanation generated by Gemini AI, paired with graphical visualizers highlighting the primary risk-increasing and risk-decreasing features determined by the LIME and SHAP interpretability engines.
* Context-sensitive defensive guidance directing the user on appropriate safe actions (e.g., advising against credential submission or recommending out-of-band verification).

---

### 3. Diagram / Figure Text Description & Reference

```
Fig. 1. Framework Architecture. End-to-end data flow and component integration of the proposed 
phishing detection framework in Gmail. Email contents are ingested directly from the Gmail 
interface via a Chrome Extension background script. The extracted text and structural metadata 
undergo TF-IDF vectorization and custom NLP feature extraction (headers, URL traits, sentiment/urgency) 
within Component 1, followed by binary classification via a Logistic Regression model. Component 2 
evaluates feature-level importance interpretability using both SHAP and LIME attribution mechanisms. 
In Component 3, Gemini AI converts the raw LIME/SHAP metrics into intuitive, human-readable phishing 
insights while applying zero-shot/few-shot capabilities to identify emerging social engineering 
threats. Finally, Component 4 delivers real-time user protection and contextual security alerts 
via a lightweight Chrome Extension UI overlay embedded within the Gmail interface.
```

---

### 4. Detailed Enumeration of Process Steps

The complete operational workflow of the framework is conducted through the following four sequential phases, formulated in academic passive voice:

1. **Email Interception and Feature Extraction:**
   Email headers, textual bodies, and hyperlink structures are programmatically ingested from the active Gmail DOM interface by the Chrome Extension background script. The harvested textual corpus is transformed into a high-dimensional sparse representation via TF-IDF vectorization, while specialized NLP parsing routines concurrently compute numerical feature descriptors for header authentication discrepancies, structural URL attributes, and linguistic urgency indicators.

2. **Statistical Inference via Logistic Regression:**
   The unified feature vector—integrating the TF-IDF vocabulary weights and domain-specific structural/linguistic features—is evaluated by the trained Logistic Regression classifier. A continuous posterior probability score $P(\text{phishing} \mid \mathbf{x})$ is generated, determining the preliminary classification of the email as either benign or malicious against calibrated decision boundaries.

3. **Dual XAI Feature Attribution Computation:**
   The prediction output and active instance vector are ingested simultaneously by the SHAP and LIME interpretability engines. Local Shapley values ($\phi_i$) are calculated across all model features to establish game-theoretic additive contributions, while localized perturbation sampling is performed by LIME to derive localized linear surrogate weights, isolating the decisive lexical and architectural triggers of the classification.

4. **LLM Cognitive Synthesis and Client-Side Alert Rendering:**
   The mathematical attribution vectors generated by SHAP and LIME, alongside the sanitized email context, are submitted to Gemini AI. The language model performs zero-shot and few-shot contextual reasoning to detect emerging social engineering vectors and synthesizes the raw attribution values into a coherent, human-readable explanatory report. The resulting threat intelligence is transmitted to the client-side Chrome Extension, where real-time visual warning banners and interactive feature-attribution dashboards are rendered dynamically over the Gmail interface.

5. **Multi-Modal Categorization, Threat Subtyping & Active Learning Feedback Loop:**
   To provide operational taxonomy beyond binary detection, an integrated categorization engine segments threats into granular subtypes (Credential Harvesting, Invoice/Payment Fraud, Executive Impersonation, and Malicious Links/Attachments) while categorizing legitimate emails into functional domains (Work, Finance, Security Alerts, Receipts, Newsletters). Pre-open dual inbox badges and an in-memory category filter bar are rendered in the Gmail DOM. In-thread alert banners supply an automated executive TL;DR summary, and a dedicated active learning feedback loop ("Wrong Category? / Report Correction") captures user corrections directly to a localized feedback store (`POST /api/v1/feedback`), enabling continuous human-in-the-loop audit logging and few-shot calibration.
