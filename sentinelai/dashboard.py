"""Streamlit views for the network-flow triage demo."""
import json
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.inference import MANIFEST, explain_flow, load_verified, score_batch
from sentinelai.investigation import csv_text, report_text
from sentinelai.validation import read_batch, validate


def display_name(name):
    branch, _, label = name.partition("__")
    return label or branch


def inspect_flow(row, score, threshold, evidence):
    left, right = st.columns([1.2, 1], gap="large")
    with left:
        st.subheader("Flow profile")
        a, b, c = st.columns(3)
        a.metric("Total bytes", f"{row['IN_BYTES'] + row['OUT_BYTES']:,.0f}")
        b.metric("Total packets", f"{row['IN_PKTS'] + row['OUT_PKTS']:,.0f}")
        c.metric("Minimum TTL", f"{row['MIN_TTL']:g}")
        st.write(f"Protocol **{row['PROTOCOL']:g}** · Source port **{row['L4_SRC_PORT']:g}** · "
                 f"Destination port **{row['L4_DST_PORT']:g}**")
        with st.expander("Inspect all 32 source fields"):
            st.dataframe(row.rename("Value").to_frame(), width="stretch")
    with right:
        st.subheader("Model decision")
        label = "Flagged for review" if score >= threshold else "Benign prediction"
        st.metric(label, f"{score:.4f}", help="Uncalibrated attack score from the reference Random Forest.")
        st.progress(float(score), text=f"Attack score · Review threshold {threshold:.4f}")
        if score >= threshold:
            st.warning("Review this flow against independent traffic or endpoint evidence.")
        st.caption("The score describes the model’s assessment of this flow. An analyst decides whether to investigate.")
    st.subheader("How the pipeline prepared this flow")
    a, b, c = st.columns(3)
    a.markdown("**Validate · 32 fields**\n\nCheck schema, numeric types, ranges and missing values.")
    b.markdown("**Engineer · 66 features**\n\nBuild traffic volumes, direction ratios, TCP bits and categorical codes.")
    c.markdown(f"**Transform · {evidence['transformed_width']} columns**\n\nApply the fitted imputer, scaler and one-hot encoder.")
    examples = pd.Series(evidence["engineered_examples"], name="Engineered value")
    with st.expander("See engineered values for this flow"):
        st.dataframe(examples.to_frame(), width="stretch")
    st.subheader("What moved the score")
    effects = pd.DataFrame(evidence["contributions"])
    if not effects.empty:
        effects["feature"] = effects["feature"].map(display_name)
        effects["effect"] *= 100
        st.bar_chart(effects, x="feature", y="effect", horizontal=True,
                     x_label="Change in attack score (percentage points)", color="#72dccc")
    st.caption(
        f"Starting score across forest roots: {evidence['baseline']:.4f}. "
        "These are the largest signed changes along the trees’ paths. "
        "All path contributions together reconcile to the final score. They describe the model, not the cause of an attack."
    )


@st.cache_resource
def get_model(path, expected_sha, features):
    return load_verified(Path(path), expected_sha, list(features))


def run_case(model, rows):
    scores = score_batch(model, rows)
    scores.insert(0, "input_row", rows.index)
    return rows.reset_index(drop=True), scores


def flow_analyzer(model, columns, example, demo):
    st.subheader("Inspect a network flow")
    if model is None:
        st.info("Public preview · Explore a saved result for this synthetic flow. CSV scoring needs a provisioned model.")
        inspect_flow(pd.Series(example[0]), demo["score"], MANIFEST["threshold"], demo)
        return
    st.caption("Edit the synthetic flow's numeric measurements. Empty cells use the fitted missing-value handling.")
    editor = st.data_editor(pd.DataFrame(example, columns=columns).T.rename(columns={0: "Value"}),
                            width="stretch", key="manual_input")
    if st.button("Score flow", type="primary"):
        st.session_state.pop("manual_case", None)
        try:
            rows = validate(editor.T, columns)
            st.session_state.manual_case = run_case(model, rows)
        except ValueError as exc:
            st.error(str(exc))
    if "manual_case" in st.session_state:
        rows, scores = st.session_state.manual_case
        prediction = scores.iloc[0]
        st.caption("Last scored values")
        inspect_flow(rows.iloc[0], prediction.attack_score, prediction.decision_threshold,
                     explain_flow(model, rows.iloc[[0]]))


def batch_analysis(model, columns, example):
    st.subheader("Validate and score a batch")
    st.caption("Use authorized or synthetic flow data. Keep confidential traffic out of this app. Limit 2 MB and 1,000 rows.")
    st.download_button("Download CSV example and template", pd.DataFrame(example, columns=columns).to_csv(index=False),
                       file_name="sentinelai_template.csv", mime="text/csv")
    if model is None:
        st.caption("Live uploads are available when the verified model is provisioned.")
        return
    use_example = st.checkbox("Use the synthetic example", key="sample_mode")
    upload_version = st.session_state.get("upload_version", 0)
    file = st.file_uploader("Flow CSV", type="csv", disabled=use_example, key=f"upload-{upload_version}")
    if st.button("Score flows", type="primary", disabled=not use_example and file is None):
        for key in ("flow_batch", "batch_errors", "reviews"):
            st.session_state.pop(key, None)
        try:
            content = (pd.DataFrame(example, columns=columns).to_csv(index=False).encode() if use_example
                       else file.getvalue())
            rows, errors = read_batch(content, columns)
            st.session_state.batch_errors = errors
            if not rows.empty:
                st.session_state.flow_batch = run_case(model, rows)
        except ValueError as exc:
            st.error(str(exc))
    if "batch_errors" in st.session_state:
        errors = st.session_state.batch_errors
        batch = st.session_state.get("flow_batch")
        count = 0 if batch is None else len(batch[1])
        st.write(f"Received **{count + len(errors):,}** · Scored **{count:,}** · Rejected **{len(errors):,}**")
        if not errors.empty:
            st.dataframe(errors, hide_index=True, width="stretch")
    if "flow_batch" in st.session_state:
        _, scores = st.session_state.flow_batch
        st.dataframe(scores, hide_index=True, width="stretch")
        st.download_button("Export scoring results", scores.to_csv(index=False), mime="text/csv",
                           file_name="sentinelai_scores.csv")
    if st.button("Clear batch and reviews"):
        for key in ("flow_batch", "batch_errors", "reviews", "manual_case"):
            st.session_state.pop(key, None)
        st.session_state.upload_version = upload_version + 1
        st.rerun()


def review_queue(model):
    st.subheader("Review and document a model decision")
    batch = st.session_state.get("flow_batch")
    manual = st.session_state.get("manual_case")
    if model is None or (batch is None and manual is None):
        st.caption("Score a flow or CSV to start a review.")
        return
    source = st.radio("Review source", ["Batch", "Single flow"], horizontal=True) if batch and manual else None
    rows, scores = manual if source == "Single flow" or batch is None else batch
    visible = scores.sort_values("attack_score", ascending=False)
    if st.toggle("Flagged flows only", value=True):
        visible = visible.loc[visible["predicted_label"].eq(1)]
    if visible.empty:
        st.caption("No flows crossed the review threshold. Turn off the filter to inspect all scored flows.")
        return
    st.dataframe(visible[["input_row", "attack_score", "triage_label"]], hide_index=True, width="stretch")
    index = st.selectbox("Select a flow", visible.index, format_func=lambda i: f"Input row {scores.loc[i, 'input_row']}")
    prediction = scores.loc[index]
    case_id = prediction.flow_id
    reviews = st.session_state.setdefault("reviews", {})
    previous = reviews.get(case_id, ("Unreviewed", ""))
    choices = ["Unreviewed", "Needs investigation", "Closed after review"]
    with st.form(f"review-{case_id}"):
        disposition = st.selectbox("Analyst disposition", choices, index=choices.index(previous[0]))
        notes = st.text_area("Analyst notes", previous[1], max_chars=500)
        if st.form_submit_button("Save review"):
            reviews[case_id] = (disposition, notes)
    try:
        evidence = explain_flow(model, rows.iloc[[index]])
        review = reviews.get(case_id, previous)
        report = report_text(prediction, rows.iloc[index], evidence, *review)
    except ValueError:
        st.error("The explanation could not be verified for this flow.")
        return
    with st.expander("Investigation report", expanded=True):
        st.text(report)
    st.download_button("Export investigation report", report, file_name="sentinelai_case.txt", mime="text/plain")
    reviewed = scores.loc[scores["flow_id"].isin(reviews)].copy()
    if not reviewed.empty:
        reviewed["analyst_disposition"] = reviewed["flow_id"].map(lambda key: reviews[key][0])
        reviewed["analyst_notes"] = reviewed["flow_id"].map(lambda key: csv_text(reviews[key][1]))
        st.download_button("Export reviews", reviewed.to_csv(index=False), mime="text/csv",
                           file_name="sentinelai_reviews.csv")


def model_intelligence(base, report, demo):
    st.subheader("Reserved UNSW benchmark")
    st.caption(f"Tuned Random Forest · {report['rows']:,} reserved flows · same-source evaluation")
    left, middle, right, other = st.columns(4)
    left.metric("Average precision", f"{report['average_precision']:.4f}")
    middle.metric("Attack recall", f"{report['recall']:.2%}")
    right.metric("Attack precision", f"{report['precision']:.2%}")
    other.metric("False-positive rate", f"{report['false_positive_rate']:.3%}")
    st.dataframe(pd.DataFrame([[report["tn"], report["fp"]], [report["fn"], report["tp"]]],
                              index=["Actual benign", "Actual attack"],
                              columns=["Predicted benign", "Predicted attack"]), width="stretch")
    with st.expander("Default and tuned model comparison"):
        st.dataframe(pd.read_csv(base / "reports/default_vs_tuned.csv"), hide_index=True)
    audit_file = base / "reports/holdout_audit.json"
    if audit_file.is_file():
        audit = json.loads(audit_file.read_text())
        st.subheader("Score reliability and errors")
        st.metric("Brier score", f"{audit['brier_score']:.4f}")
        st.caption(audit["provenance"] + ". Scores remain uncalibrated.")
        bins = pd.DataFrame(audit["reliability"])
        scores = alt.X("mean_score:Q", title="Mean attack score", scale=alt.Scale(domain=[0, 1]))
        observed = alt.Y("attack_fraction:Q", title="Observed attack fraction", scale=alt.Scale(domain=[0, 1]))
        identity = pd.DataFrame({"mean_score": [0, 1], "attack_fraction": [0, 1]})
        diagonal = alt.Chart(identity).mark_line(strokeDash=[5, 5], color="#9aaabd").encode(x=scores, y=observed)
        points = alt.Chart(bins).mark_circle(color="#72dccc").encode(
            x=scores, y=observed, size="support:Q", tooltip=["bin", "support", "mean_score", "attack_fraction"])
        st.altair_chart(diagonal + points, width="stretch")
        st.dataframe(bins, hide_index=True)
        st.dataframe(pd.DataFrame(audit["score_distribution"]), hide_index=True)
        with st.expander("Errors and support by IP protocol"):
            st.dataframe(pd.DataFrame(audit["protocol_support"]), hide_index=True)
        if "attack_family_support" in audit:
            with st.expander("Errors and support by benchmark attack family"):
                st.dataframe(pd.DataFrame(audit["attack_family_support"]), hide_index=True)
    st.subheader("Global feature importance")
    importance = pd.DataFrame(demo["global_importance"])
    importance["feature"] = importance["feature"].map(display_name)
    st.bar_chart(importance, x="feature", y="importance", horizontal=True, color="#72dccc")
    st.caption("Impurity importance describes how fitted trees split. Correlated features can share importance. "
               "TTL patterns may reflect the benchmark's capture environment.")
    feature_file = base / "reports/feature_check.json"
    if feature_file.is_file():
        with st.expander("Bounded feature and validation permutation check"):
            check = json.loads(feature_file.read_text())
            st.caption(check["design"])
            st.dataframe(pd.DataFrame(check["results"]), hide_index=True)
            st.dataframe(pd.DataFrame(check["validation_permutation"]), hide_index=True)


def dashboard(base, artifact_path, report, contract):
    columns = contract["source_input_columns"]
    example = json.loads((base / "data/synthetic_examples.json").read_text())
    demo = json.loads((base / "data/reference_demo.json").read_text())
    model = None
    if artifact_path.is_file():
        try:
            model = get_model(str(artifact_path), report["model_sha256"], tuple(columns))
        except (ValueError, OSError, TypeError, KeyError, ImportError, EOFError):
            st.error("The reference model could not be verified. Check the approved artifact and pinned environment.")
    overview, flow, batch, review, benchmark, pipeline = st.tabs([
        "Overview", "Flow analyzer", "Batch analysis", "Review queue", "Model intelligence", "Data & pipeline",
    ])
    with overview:
        st.subheader("Network-flow triage")
        st.write("Inspect traffic measurements, classify flows and assemble evidence for analyst review.")
        st.caption("Verified model available" if model is not None else "Preview mode · Saved synthetic evidence")
        st.write("Open Flow analyzer to inspect one flow, or Batch analysis to download the CSV template. "
                 "Model intelligence shows the held-out UNSW benchmark and reliability results.")
        st.link_button("Source and research", "https://github.com/ArsanyOsama/SentinelAI")
        st.caption("Course research release. Evaluation covers reserved proxy groups from one dataset source.")
    with flow:
        flow_analyzer(model, columns, example, demo)
    with batch:
        batch_analysis(model, columns, example)
    with review:
        review_queue(model)
    with benchmark:
        model_intelligence(base, report, demo)
    with pipeline:
        st.subheader("From traffic measurements to a review decision")
        st.write("Task 1 checked source quality. Task 2 defined 32 raw fields and 66 row features. "
                 "Task 3 fitted preprocessing on training partitions, producing 400 model inputs in the winner.")
        dictionary = pd.read_csv(base / "data/feature_dictionary.csv").set_index("feature")
        st.dataframe(dictionary.loc[columns].reset_index(), hide_index=True, width="stretch")
        st.caption("Address identifiers and ground truth stay outside the model. Duration and dependent rates were "
                   "deferred after observing the zero-heavy duration field.")
        st.link_button("View dataset source", "https://www.cyber.uq.edu.au/node/824#nf-unsw-nb15-v2")
