# Product engineering phases

The three course tasks established the experimental baseline. These phases turn that baseline into an AI product with verifiable components and release gates. See the [product definition](PRODUCT.md) and [assignment audit](ASSESSMENT.md).

## Phase 0 — Establish the engineering baseline

- [x] Create and push the private source repository, app entrypoint and dependency pins.
- [x] Preserve the completed Task 1–3 evidence, input contract and reference model fingerprint. Keep operational data and fitted artifact files outside Git.
- [x] Provide the local launch command and a reusable smoke check for the preview, input validation and optional reference-model scoring.
- [x] Prepare the registration handover and an analyst-facing starter with a worked synthetic flow, feature and pipeline views, a threshold decision, and model explanations. [Registration audit](REGISTRATION.md)
- [x] Verify the starter preview and the four invalid-input cases. With the approved local artifact, verify that clicking Score flows reproduces the synthetic flow's reference score.
- [ ] Verify the hosted starter URL. Streamlit currently cannot select this private repository. The runnable local release is verified, and the hosted starter remains a preview until model provisioning is ready.

**Local handover gate passed:** a clean checkout launches the starter, invalid inputs are rejected, and adding the verified artifact enables scoring. Hosted deployment remains a separate open check. See the [private-repository access instructions](https://docs.streamlit.io/deploy/streamlit-community-cloud/get-started/connect-your-github-account).

## Phase 1 — Build the scoring system

- [ ] Define versioned request and prediction contracts, including row IDs, ordered inputs, model ID, score and decision threshold.
- [x] Connect Streamlit to shared validation, artifact loading and inference modules.
- [ ] Add a model manifest and an approved provisioning path that verifies source, hashes and runtime compatibility. Fail clearly on mismatched artifacts.
- [ ] Evaluate parity with Task 3 on the five saved replay rows and a synthetic edge-case batch. Measure response time and resource use at useful batch sizes.

**Gate:** the same approved input and model yield the same score and label in the reference run and product. This phase implements final rubric 04, 05 and 08 using the Task 2 fit/transform boundary and Task 3 reload method.

## Phase 2 — Build the analyst workflow

- [ ] Support template download, bounded CSV intake, clear row-specific validation failures and a batch summary.
- [ ] Build the review queue with threshold status, case details, sorting/filtering and export of evidence-linked review records.
- [ ] Keep sample data available for the demo. Verify behavior when inputs or model assets are unavailable.

**Gate:** an analyst can complete an authorized sample triage from intake through export with a verified model. This phase implements final rubric 08 and the handbook analyst UI workflow.

## Phase 3 — Add reliability and explanations

- [ ] Profile the 234 missed attacks and 501 false alerts from the fixed UNSW test. Join approved labels to rows by offset, show subgroup support and treat this analysis as descriptive.
- [ ] Produce a reliability plot and Brier score. Use validation for any calibration or threshold change and reserve independent evaluation for a new release claim.
- [ ] Produce global importance and local explanations for a correct alert and representative errors. Map transformed outputs back to the original inputs and expose the explanations in the case view.
- [ ] Add acceptance examples for ambiguous decisions and the score's limits. Evaluate feature ablation on fitting folds if feasible.

**Gate:** the product shows traceable explanations for individual results and the report quantifies errors and reliability. This phase implements final rubric 06 and 07.

## Phase 4 — Release and deliver the course product

- [ ] Run release checks for inference parity, invalid inputs, explanation output, accessibility and deployment configuration.
- [ ] Deploy authorized scoring or package an end-to-end local scoring demo. Record the release revision, artifact hash, launch instructions and hosted link when available.
- [ ] Attach the problem/dataset card, EDA figures, preprocessing rationale, default/tuned comparison, error and reliability evidence, XAI results and a short demo. Map each deliverable to the eight final rubric sections.

**Gate:** a reviewer can reproduce the evidence and complete the analyst workflow through the released application. Tasks 1–3 and the TA baseline act as supporting evidence.

## Phase 5 — Extend the system against the professional handbook

- [ ] Verify dataset terms, schemas and eligible unique records. Keep the UQ and IoT contracts separate and distinguish source and aggregate counts.
- [ ] Run locked leave-one-source-out and training-size experiments; report per-source metrics, calibration and resource measurements.
- [ ] Compare optional boosted and deep models on equivalent splits. Add a service API only when the scoring contract is stable.
- [ ] Build a read-only evidence summary for analysts and evaluate it against a human-reviewed case set, with evidence references and unsupported-claim checks.
- [ ] Publish observed scale, reliability and limitations before claiming 100M processing or production readiness.

**Gate:** independent evaluation and measured resource diagnostics support the release claims. These handbook extensions can proceed after the course product has a working vertical slice.
