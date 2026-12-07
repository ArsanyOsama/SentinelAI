# SentinelAI product requirements

SentinelAI helps security analysts prioritize network flows for review. The product accepts supported flow records, scores them with a verified binary classifier, explains the decision, and records the analyst's review. The analyst decides what to investigate.

The **course release** is the first usable version of that workflow and delivers the final course rubric. The **professional handbook MVP** adds every handbook P0 capability, including cross-source evaluation, measured scale and evidence-grounded investigation. The existing Tasks 1–3 are the evidence baseline for both.

## Baseline from Tasks 1–3

| Baseline | What the product inherits | What the evidence establishes |
|---|---|---|
| **Task 1 – Data** | The approved UNSW source fingerprint, quality rules, original row offsets, field definitions and EDA findings | 2,390,275 eligible flows in the Task 3 scan. Task 1 explored a seeded 100,000-row subset. Source terms and counts belong to this specific dataset version. |
| **Task 2 – Preparation** | A 32-field input contract, 66 fixed row features, fold-fitted imputation, encoding and scaling | The preparation can be replayed with ordered feature names. The Task 2 fit produced 108 columns. The Task 3 winner produced 400. The product accepts the 32 source inputs and delegates final feature construction to the fitted pipeline. |
| **Task 3 – Model** | The tuned Random Forest, full fitted preprocessing, artifact fingerprint, attack threshold and five replay predictions | The model used 2,140,275 fitting rows. It achieved 0.9884 AP, 97.37% recall and 0.208% false-positive rate on 250,000 reserved same-source flows. Threshold 0.6456206 and class 1 are the reference convention. |

The held-out UNSW result is the **reference benchmark**. Model scores remain uncalibrated until reliability has been measured. Cross-source transfer, operational performance and the handbook scale milestone require separate evidence.

## Course release requirements

| ID | Product requirement | Acceptance evidence | Trace |
|---|---|---|---|
| **C1 Data lineage** | Accept a declared source schema and retain source version and stable row IDs. Preserve immutable source files and version derived partitions. | Source, permitted use, checksum, schema, raw and accepted counts, quarantine reasons and partition identity appear in a manifest. The final report links the problem, cleaning choices and three evidence-based EDA observations. | Task 1, final 01–03, handbook US-01 |
| **C2 Intake validation** | Accept bounded CSV batches against the exact ordered input contract. Distinguish missing values handled by the model from malformed fields and unsupported schemas. | Cases cover missing columns, invalid ranges and types, malformed rows, empty uploads and unknown categories. Errors identify affected rows and fields. Accepted/rejected counts reconcile with the upload. | Task 2, final 04 and 08, US-01/02 |
| **C3 Verified scoring** | Load a known model and its complete preprocessing by version, verify its fingerprint, and score only accepted inputs. Use one scoring interface for the app and future API. | The five Task 3 replay rows reproduce the recorded scores within tolerance and exact decisions. Invalid artifacts and unknown model versions fail clearly. Every result carries row, contract, model and preprocessing IDs plus score, threshold and decision. | Tasks 2–3, final 04–05 and 08, US-02 |
| **C4 Evaluation and reliability** | Show the default/tuned comparison, selection rule, confusion counts, AP, accuracy, precision, recall, F1 and ROC-AUC for the reference benchmark. Analyze errors and score reliability. | Reconcile the 234 missed attacks and 501 false alerts with saved predictions. Show subgroup support, a reliability plot and Brier score. Any new calibration, model or threshold uses validation data before independent evaluation. | Task 3, final 05–06, US-03/06 |
| **C5 Explanations** | Provide a global explanation and a local explanation for selected predictions. Map engineered inputs back to understandable measurements. | Review a correct alert, a false alert and a missed attack. Each case shows its inputs, contributing features, explanation method and limitations. Check whether an apparent signal such as TTL may reflect the source environment. | Tasks 1–3, final 07, US-04/06 |
| **C6 Analyst workflow** | Provide a queue with filtering, a case view, a human review decision and an export. Keep model decisions, dataset labels and analyst dispositions distinct. | Complete a demo from upload through scoring, review, explanation and export. The review record includes traceable evidence IDs and the original scoring context. | Final 07–08, US-04/06, handbook §30 |
| **C7 Release and reproduction** | Ship a documented, versioned Streamlit release with approved model access, a dependency file, model and dataset notes, and a short demo. | A clean checkout passes preview and scoring checks. The reviewer can launch locally or via a verified hosted URL, reproduce a prediction, and find evidence for all eight final-rubric sections. | Task 3, final 08, handbook G0/G3/G4 |

## Professional handbook MVP additions

| ID | Requirement | Acceptance evidence |
|---|---|---|
| **H1 Source shift · US-08, P0** | Compare an in-domain control and at least two source-held-out protocols. | Freeze independent sources, validate schemas and overlap, and report metrics, support and uncertainty per source. |
| **H2 Scale · US-07, P0** | Benchmark typed ingestion and inference with realistic data volumes. | Reconcile eligible unique counts and log throughput, memory, runtime and hardware. Report actual results for the 100M ambition only after acquisition, integrity and eligibility gates pass. |
| **H3 Investigation · US-05/06, P0** | Summarize approved evidence for an alert using bounded, read-only tools and human review. | Each observation cites an evidence ID. Reports distinguish hypotheses, missing evidence and unsupported claims. Score the assistant against a human-reviewed case set and a template baseline. |
| **H4 IoT + research · US-09/10** | Build a separate IoT schema and model, and consider unseen-attack and model ablations. | IoT has its own adapter, partitions, model ID and results. Compare models and feature sets on identical splits before claiming gains. |

US-01/02/03/04/06 are covered in the course requirements above at the first-release scope. US-05/07/08 extend the release toward the handbook MVP. US-09 is P1 and US-10 is P2 in the handbook.

## Constraints carried into implementation

- Unrecognized models, corrupted artifacts and unsupported schemas fail before scoring. Model loading uses verified release assets. An analyst upload supplies only input rows.
- Log immutable model, preprocessing and contract IDs. Retain enough provenance to reproduce a result without copying raw uploaded traffic into an investigation assistant.
- Use bounded, read-only inference. Keep raw exports immutable, retries idempotent, model files and secrets out of Git, and report measured throughput instead of promising an untested target.
- Show uncalibrated attack scores as scores. Set review thresholds from validation evidence and keep the original Task 3 threshold as the reference for parity.

**Current build target:** C2 and C3. The starter already has input validation and local scoring. The next change formalizes reusable request/result contracts and verifies the five Task 3 replay predictions through the product scoring interface. [Engineering phases](PHASES.md) · [Rubric assessment](ASSESSMENT.md)
