# Phased completion checklist

## Phase 0 — Make the handover reproducible

- [x] Separate source, notebooks, contracts and compact evidence from data and fitted artifacts.
- [x] Provide an app entrypoint, pinned dependencies and a launch guide.
- [x] Create the private GitHub repository and push the starter to `main`.
- [ ] Deploy the starter and confirm its hosted URL.
- [ ] Have another teammate follow the clean-checkout guide and record their result.

**Done when:** a teammate can locate each Task 1–3 result and explain the source, split and fitting boundary.

## Phase 1 — Finish the course narrative

- [ ] Agree on success criteria for attack recall and false alerts using training-side validation and the intended analyst workflow.
- [ ] Verify the source terms, write the dataset card, and explain the benchmark and proxy split limitations.
- [ ] Select one figure for each of three EDA findings and connect each to a feature or evaluation choice.
- [ ] Prepare a short rationale for all three model families and the default-versus-tuned comparison.
- [ ] If feasible, compare a raw-feature baseline and the engineered pipeline on the same training folds. Keep both results, including a small or negative gain.

**Done when:** any teammate can explain what went from Task 1 to Task 2 to Task 3 without reading the notebook.

## Phase 2 — Understand errors and score reliability

- [ ] Freeze the winner and its threshold from the completed Task 3 run.
- [ ] Profile the 234 missed attacks and 501 false alerts by feature regime, protocol and attack category where the source metadata can be joined by row offset. Show group counts with rates.
- [ ] Produce a reliability diagram and Brier score. Use validation predictions for any calibration or threshold change.
- [ ] Treat analyses after seeing the test as descriptive. Confirm any revised model on an independently reserved evaluation.

**Done when:** explain whom the model misses, how the alert threshold trades precision for recall, and what its score can mean to an analyst.

## Phase 3 — Explain the model and finish the product

- [ ] Publish a global explanation such as permutation importance on reserved validation groups, alongside built-in importance where useful.
- [ ] Explain at least one correct alert, a false positive and a missed attack. Connect transformed fields back to raw features.
- [ ] Validate sample/raw input, blanks, ranges, novel categories and exact feature ordering in the app.
- [ ] Compare app predictions and labels with the notebook on the same trusted sample and threshold.
- [ ] Add explanation view, handle missing model artifacts, and test a fresh launch. Publish a URL if access is authorized, or include the reproducible local launch.

**Done when:** a reviewer can inspect a flow, understand its score and label, see why the model flagged it, and understand the operating limits.

## Phase 4 — Submit and rehearse

- [ ] Include project statement, source citation, written EDA and cleaning, feature rationale, CV comparison, errors, reliability, limitations, XAI and app instructions.
- [ ] Attach the reference model and run evidence through the team's approved channel. Reproduce sample inference in a clean runtime.
- [ ] Record a short demo and keep an offline fallback. Rehearse one false-alert case and one missed attack.

**Done when:** all eight final requirements have an evidence link and a teammate can defend the method in discussion.

## Phase 5 — Handbook extensions

- [ ] Verify independent source inventory and eligibility before counting larger data.
- [ ] Complete leave-one-source-out and size scaling comparisons with frozen external tests.
- [ ] Add MLP/boosted baselines if the data and compute justify them. Keep the IoT schema separate.
- [ ] Benchmark latency and resources, then evaluate any read-only analyst investigation workflow against a human-reviewed case set.
- [ ] Report measured scale and limits. Keep 100M and production claims tied to release gates.

**Standout course demo:** show the transition from a typical alert to a difficult false positive, then connect the explanation back to a measured failure pattern and a proposed validation-only improvement.
