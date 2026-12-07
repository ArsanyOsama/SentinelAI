# SentinelAI Task 3 inline notebook checklist

The original completed Colab run is the reference. The separate inline notebook lets the team explain the same experiment without opening project helper files. It uses the same frozen data and creates a separate `results_unsw_inline_v1` folder. Its cells begin unexecuted.

| Task 3 requirement | Where the inline notebook shows it | Completed reference evidence |
|---|---|---|
| Research and selection | Opening table explains the supervised binary target, three models, assumptions, settings and references. | Same three model families as the TA baseline. Average precision (AP) is primary because attacks are rare. ROC-AUC is also reported. |
| Task 1 data handover | 02, 10–12 stage and verify the fingerprints, eligibility, preserved source offsets, proxy groups and fold sizes. | 2,390,275 eligible flows, 2,140,275 training rows and 250,000 reserved test rows. No source-row or proxy-group overlap across the split. |
| Task 2 feature handover | 04–08 show the 32 input fields, 66 fixed row features, numeric imputation and scaling, one-hot encoding and binary handling. | The reference winner produced 400 processed columns. The width is learned from the fitting data. |
| Defaults and correct CV | 09, 12–17 show the estimators, full pipeline fit, fold-local preprocessing, checkpoints, validation predictions, timing and AP gap chart. | Completed nine default fits. Each fitting fold exceeded 1.4 million rows. Related flow proxy groups stayed together. |
| Tune and compare | 18–20 run two settings per model on the same three folds and compare mean AP, fold standard deviation, gaps, other metrics, model size and time. | Completed 18 tuning fits. Restricting the single tree raised mean AP from 0.9234 to 0.9853 and reduced its average gap from 0.0764 to 0.0034. |
| Select using validation | 21 shows the winner rule and out-of-fold threshold selection. | Tuned Random Forest, depth 16 and minimum leaf size 10. Validation AP 0.9904 ± 0.0015. Threshold 0.6456. |
| Final fit and test | 22–24 refit on the training pool and display the reserved-test metrics, confusion matrix, precision–recall curve and ROC curve. | Test AP 0.9884, ROC-AUC 0.9996, recall 97.37%, precision 94.53%, 234 missed attacks and 501 false alerts. |
| Save, reload and check | 22, 25–26 save the complete inline pipeline, run a fresh-process reload check and validate submission artifacts. | The original joblib artifact reloaded successfully. The new inline artifact uses cloudpickle so a clean process can load the custom transformer defined in the notebook. The new fitted artifact check runs when its notebook completes. |

The order follows Task 3 and TA baseline cells 37–57. Lab 2 supplies the fit-on-training rule for encoding, imputation and scaling. The Decision Tree and Random Forest lectures motivate depth and leaf-size controls. The classification section of the rubric applies to this supervised task.

The tuned forest has a small train–validation gap on UNSW, and its test AP is close to its mean validation AP. This supports same-source generalization for the reserved proxy groups. Treat a run of the separate notebook on the same holdout as a reproducibility check. The final project still includes reliability, explainability and application work.

## What changed between the notebooks

| Area | Completed original | Separate inline version |
|---|---|---|
| Where to read the implementation | 14 code cells call `task3_models.py`, `task3_training.py` and the earlier feature helper. | 26 code cells show the feature formulas, preprocessing, model definitions, training loop, evaluation and plots. |
| Experimental inputs | Frozen UNSW partition and Task 2 feature contract. | The same files, checked by SHA-256. |
| Modeling method | Three default classifiers, three grouped folds, two tuning settings per model, AP selection and an out-of-fold threshold. | The same modeling and selection method, with a separate run identity and checkpoint folder. |
| Result evidence | A completed run in `results_unsw_v1`, including plots, metrics and successful reload. | Reference results and links appear at the top. A full run generates its own outputs in `results_unsw_inline_v1`. |
| Model file | `winner.joblib` refers to the custom transformer in a project module. | `winner.pkl` stores the inline transformer using cloudpickle and checks the fitted model in a fresh Python process. |

The inline notebook was syntax-checked without running its cells. The inline feature definitions matched all 66 Task 2 features on 128 real rows, and the transformer alone reloaded and reproduced those results in a clean process. Full model results and the fitted pipeline reload are verified for the original run. They remain pending for a full run of the inline notebook.

## Walk through the Task 3 PDF in order

The code excerpts below are shortened to show the course method. Use the numbered headings in the inline notebook to read the surrounding checks and data definitions. TA numbers count physical notebook cells, including Markdown.

### 01 Model research, selection and data readiness

- **Identify the task.** We predict `Label`, with 0 for benign and 1 for attack. The training pool has 86,169 attacks out of 2,140,275 flows. The reserved test has 8,884 attacks out of 250,000 flows. Average precision measures attack ranking across thresholds. Accuracy, ROC-AUC and the threshold-based measures support the interpretation.
- **Research three algorithms.** Logistic Regression uses a linear score with regularization. A Decision Tree learns nonlinear threshold rules. A Random Forest combines many trees to reduce the variability of a single tree. The research table states the strengths, limits, settings and library references.
- **Task 1 handover.** Cells 02 and 10–12 check the frozen data and original row offsets. The same Task 1 rules were applied to the full source. All 2,390,275 flows passed the eligibility checks. The new holdout excludes the proxy groups explored during Task 1.
- **Task 2 handover.** Cells 04–08 show 32 source inputs, 66 engineered features, and their roles. The inputs exclude `Label`, `Attack`, addresses and lineage. The fitted one-hot vocabulary and missing indicators determine the processed width. The reference winner had 400 columns.

**TA and course connection.** TA cell 39 uses the same three estimator classes. The Decision Tree lecture explains split rules and tree growth. The Random Forest lecture explains resampling and ensembles. Lab 2 explains separating feature roles and fitting transformations on training rows.

> We train three different supervised classifiers on the same flow records so the comparison isolates their modeling choices. We prioritize average precision because attacks are rare.

### 02 Build pipelines and run defaults

- **Build the pipeline.** Cells 07–09 visibly connect row formulas, numeric imputation and scaling, categorical imputation and one-hot encoding, binary handling and the estimator. The methods build directly on Task 2.
- **Start with defaults.** Logistic Regression, Decision Tree and Random Forest start at library defaults apart from the seed and the forest's CPU worker setting. Cells 15–17 show the fitting loop and write all nine default records.
- **Record evidence.** For each fold, we save estimator parameters, fitting rows, timing, training and validation AP, classification metrics, warnings, and validation predictions keyed to source offsets.

```python
return Pipeline([('row_features', RowFeatures()), ('preprocess', preprocess)])

pipeline = clone(models[name]).set_params(memory=memory)
pipeline.fit(x_train, y_train)
valid_score = probabilities(pipeline, x_valid)
```

**TA and course connection.** TA cell 39 adds preprocessing before the estimator. Lab 2's median imputation, encoding and scaling are implemented inside the fit. The inline notebook makes the Task 2 row formulas visible before the learned preprocessing steps.

> Each model starts with the same raw input columns. The pipeline learns the medians, category vocabulary and scaling from its fitting fold, then uses that fitted state on validation rows.

### 03 Pre-validation, cross-validation and model fit

- **Define the split.** Cells 10–13 verify the frozen partition. Each row has a fixed fold. There are zero shared source offsets and zero shared flow proxies across train and test. The three CV fits have 1,425,029–1,428,694 fitting rows and both classes.
- **Use the same folds.** The proxy uses the same bidirectional endpoint and protocol grouping as the reference. Groups of similar size and attack counts were distributed across folds. This implements group-aware stratification with fixed fold assignments.
- **Report central performance and spread.** Cell 17 compares the mean and standard deviation of validation AP and the mean training AP. Warnings such as Logistic Regression hitting the iteration limit remain in the saved logs.
- **Check generalization.** The default tree's training AP was almost 1.0, and its validation AP was 0.9234. Its 0.0764 gap is clear evidence of overfitting in this experiment. Logistic Regression's default gap was 0.0006. The forest led the defaults with 0.9849 validation AP and a 0.0148 gap. Small gaps describe consistency on these folds. The reserved test checks the selected model independently of fold scoring.

```python
fit_rows = fold_ids.ge(0) & fold_ids.ne(fold)
validation_rows = fold_ids.eq(fold)
ap_gap = train_ap - validation_ap
```

**TA and course connection.** TA cells 41–42 use `StratifiedKFold`, `cross_validate` and a train-versus-validation chart. SentinelAI implements the same train/validation boundary with a manual loop over frozen proxy groups. This lets us record checkpoints, fitting row counts and per-row validation predictions while preventing related proxy groups from crossing folds.

> A small gap alone is insufficient. We read validation AP, the gap, and the fold spread together. The default single tree had the clearest generalization problem.

### 04 Tune after the defaults

- **Choose a small search.** Cell 09 declares two alternatives per estimator. Logistic Regression changes regularization or class weighting. The tree and forest change maximum depth and minimum leaf size. Cells 18–20 use the same folds and scoring rule as the defaults.
- **Run the search on training data.** Six configurations across three folds produce 18 tuned fits. Each candidate is compared against its default using validation AP.
- **Explain the effect.** The tuned tree improved from 0.9234 to 0.9853 AP and fell from about 8,708 to 299 nodes. The tuned forest improved from 0.9849 to 0.9904 and its gap fell from 0.0148 to 0.0029. The Logistic Regression default remained better than its two variants.

```python
pipeline.set_params(model__max_depth=16, model__min_samples_leaf=10)
```

**TA and course connection.** TA cell 44 uses `GridSearchCV`. SentinelAI runs a documented manual search, another option allowed by the PDF, and saves results after each fit. Depth and leaf size follow the tree lectures' discussion of model capacity.

> Restricting growth made the trees smaller and improved validation AP. The smaller gap matters here because it came with better validation scores.

### 05 Report metrics and diagnostic plots

- **Check classification metrics.** Cells 14 and 24 compute AP, accuracy, attack precision, attack recall, F1, ROC-AUC, false-positive rate and confusion counts. Cells 17 and 24 contain the code for the AP-gap chart, confusion matrix, precision–recall curve and ROC curve.
- **Read the test errors.** The reference winner achieved AP 0.9884, ROC-AUC 0.9996, accuracy 99.706%, precision 94.53%, recall 97.37% and F1 95.92%. It correctly caught 8,650 attacks, missed 234, and raised 501 false alerts among 241,116 benign flows.
- **Read the denominator.** AP and ROC-AUC describe ranking across thresholds. Confusion counts, precision, recall, F1 and the false-positive rate use the selected threshold. The test false-positive rate was 0.208%, about 21 false alerts per 10,000 benign flows.

```python
predicted_label = (score >= threshold).astype(np.int8)
tn, fp, fn, tp = confusion_matrix(y, predicted_label, labels=[0, 1]).ravel()
```

**TA and course connection.** The TA reports classification metrics and diagnostic plots in cells 50–51. The classification criteria apply to this supervised project. Regression metrics and clustering diagnostics do not apply.

> Around 96.45% of test flows are benign, so we explain the accuracy alongside missed attacks, false alarms, precision and recall.

### 06 Compare and select before the holdout

- **Compare candidates.** Cells 19–20 show each default next to its best tuned alternative, including mean AP, spread, supporting metrics, training–validation gap, fit time and model size. The original completed run used the same selection logic.
- **Choose from validation.** Cell 21 selects the highest mean validation AP. The winner was Random Forest `tune_1`, with `max_depth=16`, `min_samples_leaf=10`, and validation AP 0.9904 ± 0.0015. The threshold of 0.6456 maximized attack F1 on pooled out-of-fold predictions.
- **Explain the trade-off.** The tuned Decision Tree was about 0.51 AP percentage points behind the tuned forest on validation and averaged only 299 nodes. The forest ranked highest under our chosen criterion. Fit timings include preprocessing and cache effects.

**TA and course connection.** TA cells 46–48 compare default and tuned CV results and select the winner by validation ROC-AUC. SentinelAI ranks by AP and still reports ROC-AUC. It also selects the classification threshold within training-only validation.

> The forest won by mean validation AP. We fixed its decision threshold using out-of-fold training predictions before looking at reserved-test performance.

### 07 Final fit, test, save and reload

- **Refit and evaluate.** Cells 22–24 learn the selected pipeline from all 2,140,275 fitting rows, then evaluate it on 250,000 reserved flows. The reference test AP was close to mean validation AP. That supports generalization to reserved groups from this same UNSW source.
- **Save the complete preparation with the classifier.** The artifact includes preprocessing, feature names, winner settings and threshold. Metrics, split fingerprints and diagnostic plots are saved alongside it.
- **Reload and verify.** Cell 25 compares fresh-process predictions with saved scores and labels for five rows. Cell 26 checks the presence of all required evidence. The original notebook completed its five-row reload and submission checklist. These checks run again for the inline artifact when the separate notebook is executed.

**TA and course connection.** TA cells 50–55 refit the selected pipeline, evaluate the reserved test, save it and verify reloaded predictions. The inline version uses a fresh Python process because the custom transformer is defined inside the notebook.

> The completed reference run passed all Task 3 checks. Repeating the inline version checks reproducibility on the same holdout. An independent source evaluation remains part of the wider project.

## Evidence and sources

- [Task 3 PDF](<D:/ECUjourney/ECU/Year 3/Sem 5/Machine Learning and Deep Learning/Project/Task 3 for ML.pdf>)
- [Lab 2 on preprocessing](<D:/ECUjourney/ECU/Year 3/Sem 5/Machine Learning and Deep Learning/2/Lab_2_Invalid_Values_Outliers_EDA_Preprocessing.pdf>)
- [Decision Tree lecture](<D:/ECUjourney/ECU/Year 3/Sem 5/Machine Learning and Deep Learning/3/Decision Tree.pdf>) and [Random Forest lecture](<D:/ECUjourney/ECU/Year 3/Sem 5/Machine Learning and Deep Learning/3/Random Forest.pdf>)
- [TA Cardiovascular notebook](<D:/ECUjourney/ECU/Year 3/Sem 5/Machine Learning and Deep Learning/Cardiovascular_ML_Project/Cardiovascular_ML_Project.ipynb>)
- [Completed Task 3 original](https://colab.research.google.com/drive/1Fbkci570MvOPBNv6L-D00MzMb8gF3fpA) and [separate inline notebook](https://colab.research.google.com/drive/1nSRqIiDWLG8_p6X9YeXTTlW95YduzENp)
- [Default-versus-tuned results](https://drive.google.com/file/d/1dFvjTvANHM9glayczDy4FnghMWBdgW1Y/view), [final metrics](https://drive.google.com/file/d/1v2WNicTu-ig27BBncWmdFvyi7uJp5DG9/view), [plots](https://drive.google.com/file/d/1qebsVN2UG34JSWF30_XyNhmi3Ir7EhKT/view) and [completed submission checklist](https://drive.google.com/file/d/1UJfQVtVOOEcyUO5aatecFoBVfibUphGG/view)
