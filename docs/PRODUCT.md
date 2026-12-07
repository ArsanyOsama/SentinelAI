# SentinelAI product definition

SentinelAI is a network-flow triage tool for security analysts. In the first release an analyst supplies flow records, receives an attack score and review decision per record, and can inspect the evidence for that decision. The analyst remains responsible for deciding whether an alert warrants investigation.

## Product workflow

| Stage | Input | Output |
|---|---|---|
| Validate | Flow records matching a versioned input contract | Accepted rows and actionable row-level input errors |
| Score | Accepted rows and a verified fitted pipeline | Attack score, threshold, review label and model version |
| Review | Scored flows and recorded model evidence | Filterable review queue and an explanation for the selected flow |
| Record | Analyst review decision and linked evidence | Exportable review record and a trace of the model, data contract and decision settings |

The threshold decision is a review signal. The initial model outputs an uncalibrated score. A later reliability evaluation determines whether a calibrated probability can be shown.

## System boundaries

- **Data pipeline:** source inventory, terms, checksums, typed inputs, lineage, and frozen partitions. Keep observed, eligible, trained and evaluated counts separate. Use Task 1 quality decisions and Task 2 feature definitions as the baseline.
- **Model pipeline:** the saved transformer, preprocessing, classifier and threshold form one versioned inference artifact. Any training change gets a new experiment version. Freeze thresholds using validation and keep a separate test for an independent evaluation.
- **Inference layer:** a shared validation and scoring interface serves the app and any future API. Each prediction records the contract version, model version and threshold. Explanations map transformed features to analyst-readable inputs.
- **Application:** Streamlit presents accepted and rejected records, the review queue, a case view and exports. The hosted starter currently shows benchmark evidence when no model is present. Serve the verified artifact through a controlled release process before enabling hosted scoring.
- **Investigation assistant:** a later, read-only feature can summarize bounded evidence already linked to a case. Every factual claim must point to the evidence. The assistant does not take action on a network or decide incident disposition.

## Evidence and claim limits

The completed Tasks 1–3 are the product's research baseline. The reference Random Forest used 2,140,275 fitting rows and reached 0.9884 average precision on 250,000 reserved UNSW flows. Those results establish a same-source benchmark. Cross-source generalization, score calibration, operational latency, the IoT track and 100M-scale processing each require separate evidence.

The course final deliverable is the finished first release, evaluated model and documented results. The handbook extends it with independent sources, scaling, deeper model comparisons, additional interfaces and a measured investigation assistant. [Requirements and acceptance checks](REQUIREMENTS.md) · [Product phases](PHASES.md) · [Rubric assessment](ASSESSMENT.md)
