# SentinelAI v1.0 release candidate

The course release covers the UNSW benchmark and a local model-enabled analyst workflow. The release branch stays separate from the public Phase 0 deployment until review. The larger cross-source, IoT, deep-learning and scale milestones remain outside this course release.

## Evidence and acceptance

| Gate | Result | Evidence |
|---|---|---|
| Source and baseline | Verified locally | Frozen inputs and manifest match the Task 3 handover hashes. The executed Task 1, Task 2 and Task 3 notebooks were identified by their saved outputs. The model SHA-256 and the five original replay scores match. |
| Final 01–03 · Data | Evidence preserved | Master notebook sections 1–2, Task 1 checklist and EDA findings. There are 2,390,275 eligible rows. The EDA sample was 100,000. Zero-heavy duration, class imbalance and byte/packet correlation informed the design. |
| Final 04 · Preparation | Verified | Master sections 3–4, `data/feature_contract.json` and `reports/feature_check.json`. The original fit uses 32 raw fields, 66 row features and a 400-column fitted matrix. The bounded ablation gave 0.97135 AP with full engineering and 0.96698 with reduced engineering on 8,000 validation rows. |
| Final 05 · Models | Saved results verified against recorded comparisons | Master section 5 and `reports/default_vs_tuned.csv`. Three models share folds and preprocessing. The tuned forest's mean CV AP is 0.9904. |
| Final 06 · Evaluation | Replay passed, family analysis conditional | Master sections 6–7 and `reports/holdout_audit.json`. All 250,000 reserved predictions were replayed. TN 240,615, FP 501, FN 234 and TP 8,650 matched exactly. AP is 0.9884 to reporting precision. Brier is 0.002412. Protocol support and error score distributions are included. Original `.npz` and raw family labels need separate readback. |
| Final 07 · Explanations | Verified | Master sections 8–9, fitted-forest impurity ranking, per-flow path effects for five private representative cases, and development-fold permutation on a separate bounded forest. Full path contributions reconcile with the saved model score. Neither method establishes a causal attack signal. |
| Final 08 · App | Local release candidate | Input validation, partial CSV acceptance, verified replay, session-local triage and review, evidence report and safe export. The public deployment remains Phase 0 preview until review. |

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

## Acceptance still to close

1. Compare against the original prediction file and add family-level errors if the verified source CSV is available. The current replay already reconciles the reference counts and includes protocol-level support.
2. Record a short demo with the local verified model. Cover validation, scoring, review and export. The README has local launch commands.
3. Review the release branch before publishing. The model may be provisioned only through an approved hosting path. The public preview remains usable without that file.
