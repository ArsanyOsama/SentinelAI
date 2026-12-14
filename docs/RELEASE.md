# SentinelAI v1.0 release candidate

## Cumulative baseline at `cbbc19a`

| Inherited requirement | Baseline status | Evidence or remaining gap |
|---|---|---|
| Final acceptance · Session 1 reconciliation, provenance, frozen partitions, model selection, original parity, errors, calibration evidence, explanations and reload | PASS | Acceptance table below, `reports/holdout_audit.json`, `reports/feature_check.json`, model manifest and executed defense sections 1–11. |
| Final acceptance · Course, labs, Task 1–3, final rubric and TA alignment | PASS | Course and TA traceability below and `docs/ASSESSMENT.md`. Concepts considered but excluded are documented in the defense notes. |
| Final acceptance · Application hardening, edge cases, resource measurement, isolation and evidence exports | PASS | Prior clean pinned environment and `scripts/smoke_app.py`; local capacity sample and successful public recorded report download. |
| Final acceptance · University archive, launch guide, study materials and model access | PARTIAL | Verified 64-file private Session 2 archive on C:. D: synchronization and verified team roster outstanding. |
| Final acceptance · Public deployment and revision control | PARTIAL | Public recorded release verified from `release/v1.0`. Runtime layout lacks a visible build identifier. Original `main` registration app is a separate deployment. |
| Product demonstration · Guided synthetic and private correct, missed and false-alert cases | PASS | `data/guided_examples.json`, private case bundle, `sentinelai/demo.py`, public walkthrough and automated local cases. |
| Product demonstration · Score explanations, comparison, uncertainty and human review | PARTIAL | Exact attribution, export and separate dispositions are verified. The score bar lacks a threshold marker and findings follow the review form. |
| Product demonstration · Overview, workload, model assurance, confusion, comparison, reliability and capacity | PASS | `sentinelai/dashboard.py`, `sentinelai/demo.py`, prior browser acceptance and frozen reports. Workload is explicitly conditional. |
| Product quality · Compact consistent navigation, progressive disclosure, responsive hierarchy and batch summaries | PARTIAL | Views are wired and one prior mobile width fit. Horizontal navigation wraps and batch summary omits flagged/below-threshold totals. |
| Product quality · Future integration boundaries, simple editable architecture, no fake telemetry | PASS | Separate validation, inference, investigation and Streamlit views with pinned dependencies. |
| Public portfolio · README architecture, capabilities, benchmark, cards, reproduction, limitations, roadmap, attribution and LinkedIn script | PARTIAL | README, this audit, `docs/PRODUCT.md` and `docs/DEMO.md`. Repository screenshots and independently verified team roster still needed. |
| Cumulative acceptance · Six audience checks and desktop/mobile before-and-after evidence | PARTIAL | Prior audience review recorded below. Current-session comparison pending. |
| Public live inference and fresh-visitor scored workflows | BLOCKED | Team approval for cloud use of the private fitted model and a restricted delivery URL are missing. |
| Roster, course video and official submission | BLOCKED | Team names and enrollment details must come from the official roster. Demo recording and submission are team actions. |
| Enterprise deployment, sustained cloud load and independent-network claims | DEFERRED | Outside the approved research-release scope. |

## UX.2.1 closure

| Gate | Status | Evidence |
|---|---|---|
| Product hierarchy and responsive navigation | PASS | Sidebar workspace navigation, contextual actions, compact overview and before/after captures at 1280 and 390 pixels in `docs/screenshots/`. Browser check found zero horizontal overflow on the phone overview. |
| Guided evidence, batch summaries and analyst assessment | PASS | Score and threshold share a chart. Feature preparation and exact contributions are expandable. Batch counts reconcile across acceptance and disposition. Independent verification precedes the report and human disposition. Local and recorded-mode regressions passed. |
| Hosted model provisioning | BLOCKED | The loader passed bounded-response, matching-artifact, wrong-payload and redirect tests. Real hosted scoring needs an approved private artifact URL. [Operator steps](REPRODUCTION.md#controlled-cloud-inference) |
| Scientific and academic preservation | PASS | Model, threshold, reports, original notebooks and executed defense evidence retained from the verified checkpoint. Scientific acceptance carries forward. |
| Submission metadata and final recording | BLOCKED | Await the official team roster and team-recorded demonstration. |
| Public portfolio artifacts | PASS | README contains actual comparison images and the architecture diagram. The model card, research limitations, reproducibility and [LinkedIn walkthrough](DEMO.md) use observed evidence. |

The course release covers the UNSW benchmark, public guided demonstration and local model-enabled analyst workflow. The larger cross-source, IoT, deep-learning and scale milestones remain outside this course release. The hosted build uses `release/v1.0`, root `streamlit_app.py` and Python 3.12. Public sharing, the synthetic case picker and the model-assurance views were verified on 14 December 2026. [Hosted v1.0 preview](https://sentinelai-v1-arsanyosama.streamlit.app/)

## Evidence and acceptance

| Gate | Result | Evidence |
|---|---|---|
| Source and baseline | Verified locally | Frozen inputs and manifest match the Task 3 handover hashes. The executed Task 1, Task 2 and Task 3 notebooks were identified by their saved outputs. The model SHA-256 and the five original replay scores match. |
| Final 01–03 · Data | Evidence preserved | Master notebook sections 1–2, Task 1 checklist and EDA findings. There are 2,390,275 eligible rows. The EDA sample was 100,000. Zero-heavy duration, class imbalance and byte/packet correlation informed the design. |
| Final 04 · Preparation | Verified | Master sections 3–4, `data/feature_contract.json` and `reports/feature_check.json`. The original fit uses 32 raw fields, 66 row features and a 400-column fitted matrix. The bounded ablation gave 0.97135 AP with full engineering and 0.96698 with reduced engineering on 8,000 validation rows. |
| Final 05 · Models | Saved results verified against recorded comparisons | Master section 5 and `reports/default_vs_tuned.csv`. Three models share folds and preprocessing. The tuned forest's mean CV AP is 0.9904. |
| Final 06 · Evaluation | Original checkpoint parity and family labels verified | Master sections 6–7 and `reports/holdout_audit.json`. All 250,000 saved offsets, labels and decisions matched the frozen replay. Scores passed numerical tolerance. TN 240,615, FP 501, FN 234 and TP 8,650 matched exactly. AP is 0.9884 to reporting precision. Brier is 0.002412. The family join used source offsets and checked the raw CSV fingerprint and binary labels. |
| Final 07 · Explanations | Verified | Master sections 8–9, fitted-forest impurity ranking, per-flow path effects for five private representative cases, and development-fold permutation on a separate bounded forest. Full path contributions reconcile with the saved model score. Neither method establishes a causal attack signal. |
| Final 08 · App | Local acceptance passed | Guided scoring, input validation, batch scoring, session-local review, evidence reports and exports. The public demo uses safe recorded synthetic examples. The approved model and private benchmark cases can be provisioned locally. |

See [the full rubric assessment](ASSESSMENT.md), [product requirements](REQUIREMENTS.md) and [decision and reproduction details](REPRODUCTION.md).

## Data and model cards

**Data.** NF-UNSW-NB15-v2 is a labeled network-flow benchmark from the University of Queensland. Source CSV fingerprint and reproduction steps are recorded with the contract. The fit pool has 2,140,275 flows and the reserved set has 250,000, including 8,884 attacks. Proxy-group membership prevents a known split overlap. An independent capture environment was outside this release. Source data and individual research rows belong in the private academic workspace. [Publisher dataset page](https://www.cyber.uq.edu.au/node/824#nf-unsw-nb15-v2)

**Model.** The Task 3 Random Forest bundles the approved row transformer, learned numeric and categorical preparation, and the classifier. The `data/model_manifest.json` file specifies its identity, threshold, input version and compatible scikit-learn version. Scores are uncalibrated. A model flag prompts human review. Binary outputs do not identify an attack family or confirm an intrusion.

**Capacity sample.** On Windows with Python 3.11.9, the 2,292,614-byte artifact took 0.72 seconds to verify and load. The inference process working set was 145 MiB before loading, 171 MiB after loading and 176 MiB after scoring and explaining. One cold synthetic flow took 0.29 seconds. A warmed batch of 1,000 repeated synthetic flows took 0.25 seconds and one explanation took 0.60 seconds. These are single-run local process measurements. Streamlit Cloud latency, peak memory and concurrent traffic remain unmeasured.

## Course and TA traceability

| Source | Where to demonstrate it |
|---|---|
| Data Foundations and Lab 2 | Master 1–4. Show data types, descriptive statistics, IQR choices, train-only median imputation, encoding and scaling. |
| KNN and model evaluation | Master 4–7. Explain why validation splits and attack-focused metrics matter and why distance-based inference was a poor first fit at this scale. |
| Decision Tree, Random Forest and Logistic Regression labs | Master 5–6. Compare tree depth and leaf support, forest averaging and the regularized linear comparator. |
| Naive Bayes, Linear Regression and clustering lectures | Master introduction and [Task 3 teaching notes](TASK3_TEACHING_NOTES.md). Explain the binary objective and the modeling assumptions behind the alternatives. |
| TA Cardiovascular notebook, cells 37–57 | Master 4–11. The same sequence covers pipeline, defaults, validation, tuning, evaluation and reload. SentinelAI uses frozen proxy groups and attack AP because traffic rows and class balance differ from the TA dataset. |

## Final findings and open checks

- Two Drive prediction files contained 250,000 rows. The checkpoint with SHA-256 `879bf9cc17b9fc0dec3d1474bd39927e6af966d2f0aa3a236a7cac267d93fb0e` identified the approved model. The other file reported model hash `91506558f78b83bfef4da613d8c2c643706d4f7eaa4a815b074d2bd090185ad3` and was excluded.
- Fuzzers contributed 94 misses out of 2,331 labeled flows, and Exploits contributed 80 out of 3,442. Analysis had 25 misses out of 193, about 13%. These are descriptive benchmark labels. The classifier produces a binary decision.
- The guided workspace distinguishes model prediction, benchmark label, missing evidence and human disposition. The workload simulator is conditional on the selected prevalence and on benchmark rates transferring to the scenario. Real transfer and traffic baselines still need measurement.
- The fitted model, source CSV, row-level predictions and benchmark case records stay in the approved private workspace. Live cloud scoring needs a secure artifact provisioning path and a hosted test. [Demo and delivery notes](DEMO.md)

## Demonstration acceptance

| Audience | Verified behavior |
|---|---|
| University evaluator | All 12 defense cells executed and captured. Task-to-rubric traceability and original executed notebook evidence are in the academic package. |
| Security analyst | Verified live and recorded score provenance, path evidence, threshold decisions, investigation report and local review exports. |
| ML researcher | Original prediction parity, attack-family offsets, reliability bins, development-fold permutation and full path reconciliation. |
| Software engineer | Clean pinned install and dependency check, model-enabled and preview smoke tests, malformed inputs and review isolation. |
| Recruiter | Guided synthetic example demonstrates the workflow without publishing the fitted model or private records. |
| Public visitor | Verified public sharing, labeled recorded examples, plain-language score explanation and scenario estimates. The guided screen fit a 390-pixel viewport during local browser verification. |

## UX.2.2 acceptance

| Check | Evidence |
|---|---|
| Threshold and protocol | Live local TCP scored 0.4478, below the 0.6456 cutoff. Live UDP scored 0.7485, above it. The amber cutoff and teal score both have matching text. |
| Layout | Checked the desktop overview and the investigation panel at 390 pixels. [Desktop](screenshots/ux22-desktop.jpg) · [Phone](screenshots/ux22-mobile.jpg) |
| Application regression | Model-enabled and recorded-preview suites passed. They include input rejection, batch scoring, review isolation, export, and four private benchmark cases in local model mode. |
| Scientific evidence | The frozen model, threshold, reports, and defense notebook remain unchanged. All 250,000 holdout predictions previously passed replay parity. |
| Hosted acceptance | Verify the visible UX.2.2 version and recorded workflow after deployment. Hosted live scoring requires approved private artifact provisioning and a fresh session test. |
| Academic submission | Team roster and recorded demonstration require team completion. |
