# Final project readiness assessment

The [v1.0 release audit](RELEASE.md) records the current implementation, tests and remaining acceptance items. The assessment below records the Phase 0 baseline and the broader handbook milestones.

The submission has an executed UNSW modeling workflow, a tested model reload from Task 3 and a public Phase 0 dashboard. The starter demonstrates local and global explanations, and the clean-checkout scoring test reproduced the synthetic flow's reference score with the approved artifact. The final release still needs case-level error and reliability analysis, explanations for representative errors, and a demonstrated analyst workflow from scoring through review. The handbook's larger research program has separate completion criteria.

## Task sheets

| Assignment | Criteria reconciled | Evidence and remaining qualifications |
|---|---|---|
| Task 1, data understanding | Load, random sample, dimensions, types, column names, definitions, descriptive statistics, cardinality and class balance | Full audit of 2,390,275 rows and 45 source columns, with detailed EDA on a seeded 100,000-row sample. Source attacks 3.98%. |
| Task 1, cleaning and EDA | Missingness, invalid values, exact duplicates, IQR flags, treatment comparison, univariate/target/pair plots, correlation, grouping and observations | No sample quarantine or missing original values. Zero extra exact raw duplicates. Incoming bytes had 11,293 IQR flags and valid extremes were retained. Duration had 94,087 zeros and was deferred from initial inputs. Exact duplicates and event uniqueness are different checks. |
| Task 2, feature engineering | Identify, create, review and define inputs | 32 source inputs and 66 row features. Explain exclusions for labels, identities, suspect duration/rates and an apparently redundant packet length field. |
| Task 2, splitting and preparation | Stratify, avoid leakage, impute, encode and scale | 80,000/20,000 development split. Learned transforms fit only on train. Clustering is outside the selected supervised task. The Task 2 holdout had prior EDA exposure and overlapping proxies. |
| Task 2, final checks | Shape, finite features, ordered names, unknown category, saved preparation and replay | 108 processed columns in that fit. Successful replay. The Task 3 final fitted vocabulary produced 400 columns. |
| Task 3, research and defaults | Justify three models, baseline first, pipeline, record settings/time/predictions | Logistic Regression, Decision Tree and Random Forest. Nine default fits on the same three frozen folds. |
| Task 3, validation and tuning | Appropriate CV, holdout separation, mean and SD, fit gap, small search | About 1.43M fitting rows per fold, whole flow proxy groups kept together. Eighteen tuned fits. AP gaps and convergence warnings recorded. |
| Task 3, compare and deliver | Suitable metrics and plots, select by validation, refit, test, save and reload | Tuned forest achieved 0.9904 mean validation AP and 0.9884 reserved-test AP. All 14 reference cells completed, with 27 validation checkpoints and five-row replay. Inline version documents the same logic and awaits a full reproduction run. |

The Task 1 and Task 2 checklist CSVs preserve the underlying item-by-item evidence in `reports/`. Use the [marked Task 3 submission checklist](https://drive.google.com/file/d/1UJfQVtVOOEcyUO5aatecFoBVfibUphGG/view) and [Task 3 rubric mapping](https://drive.google.com/file/d/1D0vamEU58A8TfcAKAvrd1xv8crrjvUEN/view) for the reference execution.

## Final PDF requirements

| Section | Readiness | Evidence and acceptance criterion |
|---|---|---|
| 01 Problem and data | Substantially covered | Define analyst use case, target, features, imbalance and provenance. Add measurable acceptance targets tied to triage and confirm the exact use and redistribution terms before sharing raw data. |
| 02 Cleaning | Covered | Show before/after counts and the justified choices for absence, invalid values, duplicates and retain/cap/log/remove. Keep raw values and the audit trail. |
| 03 EDA | Covered | Curate distributions, boxplots, categories, correlations, scatter, label comparisons and GroupBy. Report three measured findings and their implications: class imbalance, zero-heavy duration, and packet/byte redundancy. Include rare group support and document any multicollinearity analysis used. |
| 04 Preprocessing | Mostly covered | Document the same ordered schema and fold-local transformations. Add a controlled features-with/without comparison if feasible using only the frozen fitting pool. The existing balanced-weight logistic candidate is a documented imbalance experiment. |
| 05 Model development | Covered | Keep three defaults, tuned comparison, split method, metrics, times, complexity and selection rationale. Fit time includes cache and preparation effects. |
| 06 Evaluation, errors and reliability | Partial | Recorded accuracy, AP, ROC-AUC, precision, recall, F1 and confusion counts. Profile FP/FN cases and subgroup support. Report Brier score and a reliability diagram before calling scores calibrated. Keep the completed holdout as fixed evidence and use training-only validation for new choices. |
| 07 Explainability | Partial | The starter shows global Random Forest impurity importance and per-flow changes in attack score along the forest's decision paths. Add global validation permutation or SHAP importance and local explanations for representative true and false decisions. Interpret TTL as potentially source-specific. |
| 08 Streamlit and submission | Public starter verified | The flow triage view shows the input contract, engineered features, preprocessing stages, score, threshold and feature effects. The public dashboard uses a saved synthetic result. Local scoring passed with the approved model. Remaining submission work includes the final report, short demo and a scored upload with analyst review. [Dashboard](https://sentinelai-arsanyosama.streamlit.app/) |

## Course and TA alignment

Data Foundations and Lab 2 informed semantic types, numeric summaries, outlier policies, encoding, scaling and train-only fitting. The KNN/evaluation material informed split hygiene and the cost of distance-based inference. The Decision Tree and Random Forest material informed tree size and ensemble choices. Logistic Regression provides the regularized linear comparator. Naive Bayes, Linear Regression, clustering and deep-learning lessons informed the alternatives discussion. The final rubric asks for three suitable models, and the current task is binary classification.

TA Cardiovascular baseline cells 37–57 provide the sequence from pipeline and defaults to CV, tuning, comparison, evaluation and reload. SentinelAI adapts row-stratified CV to frozen proxy-group folds, GridSearchCV to a documented manual search, and the primary metric to average precision because attacks are rare. ROC-AUC remains available. The threshold was set from out-of-fold validation predictions.

## Professional handbook track

| Handbook area | Status for the current repository |
|---|---|
| Provenance, split hygiene, reproducible baseline | Evidence exists for the UNSW source and frozen benchmark. Broader source registry and rights checks still apply. |
| Larger UQ source collection and IoT benchmark | Independent research work. Needs verified acquisition, source and schema mapping, cross-source deduplication, and separate IoT preparation. Aggregate and parent datasets can overlap. |
| Leave-one-source-out and scaling | Still to run. Freeze external sources, compare nested fitting sizes using matching evaluation, and record measured memory, latency and throughput. |
| Additional learning systems and ablations | Handbook stretch work includes boosted models, MLP and controlled comparisons. The course comparison already has three classical models. |
| Analyst tools and agent investigation | Starter triage view with flow detail, score evidence and a flagged-flow queue when the approved model is provisioned. Saved investigations and human dispositions remain future work. |
| 100M processing, production and release gates | Unverified. Report observed eligible and independently counted records, hardware and test evidence before claiming scale, reliability or production readiness. |

The benchmark result is strong for reserved groups drawn from UNSW. Proxy separation does not establish capture independence or cross-network transfer. See the [publisher's dataset description](https://www.cyber.uq.edu.au/node/824).
