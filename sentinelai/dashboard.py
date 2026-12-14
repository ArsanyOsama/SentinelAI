"""Streamlit views for the network-flow triage demo."""
import json
from pathlib import Path

import altair as alt
import pandas as pd
from requests import RequestException
import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError
from urllib3.exceptions import HTTPError

from sentinelai.demo import guided_demo, workload_simulator
from sentinelai.inference import MANIFEST, explain_flow, load_hosted_model, load_verified, score_batch
from sentinelai.investigation import csv_text, report_text
from sentinelai.validation import read_batch, validate

SECTIONS = ["Overview", "Guided demo", "Flow analyzer", "Batch analysis", "Review queue",
            "Model assurance", "Data & pipeline"]


def open_section(label, section, primary=False):
    st.button(label, type="primary" if primary else "secondary",
              on_click=lambda: st.session_state.update(workspace=section))


def score_comparison(score, threshold):
    data = pd.DataFrame({"value": [score, threshold], "marker": ["Attack score", "Review threshold"]})
    axis = alt.X("value:Q", title=None, scale=alt.Scale(domain=[0, 1]), axis=alt.Axis(tickCount=5))
    base = alt.Chart(data).encode(x=axis)
    rule = base.transform_filter(alt.datum.marker == "Review threshold").mark_rule(
        strokeDash=[4, 3], strokeWidth=2, color="#e6ad62")
    point = base.transform_filter(alt.datum.marker == "Attack score").mark_point(
        filled=True, color="#72dccc", size=130).encode(y=alt.value(18))
    st.altair_chart((rule + point).properties(height=36), width="stretch")
    direction = "above" if score >= threshold else "below"
    if score == threshold:
        st.caption(f"Score meets the {threshold:.4f} review threshold.")
    else:
        st.caption(f"Score is {abs(score - threshold):.4f} {direction} the {threshold:.4f} review threshold.")


def display_name(name):
    branch, _, label = name.partition("__")
    return label or branch


def readable_feature(name):
    label = display_name(name)
    friendly = {"MIN_TTL": "Minimum IP time to live", "MAX_TTL": "Maximum IP time to live",
                "NUM_PKTS_UP_TO_128_BYTES": "Packets up to 128 bytes", "total_bytes": "Total bytes",
                "out_mean_packet_bytes": "Average outgoing packet size", "packet_balance": "Packet direction balance",
                "tcp_psh": "TCP push flag", "cat_protocol_17": "UDP protocol indicator",
                "cat_dst_port_band": "Destination port range", "cat_protocol": "IP protocol category"}
    plain = label.removeprefix("log1p_")
    return friendly.get(plain, plain.replace("_", " ").capitalize())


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
        score_comparison(score, threshold)
        if score >= threshold:
            st.warning("Review this flow against independent traffic or endpoint evidence.")
        st.caption("The model compares this flow with patterns learned from the benchmark. An analyst decides whether to investigate.")
    examples = pd.Series(evidence["engineered_examples"], name="Engineered value")
    with st.expander(f"Feature preparation · 32 raw fields → 66 row features → {evidence['transformed_width']} model inputs"):
        st.write("Validation checks schema, numeric values and ranges. Feature engineering calculates flow totals and protocol indicators. Fitted preprocessing applies training medians, scales and categories.")
        st.dataframe(examples.to_frame(), width="stretch")
    st.subheader("What moved the score")
    effects = pd.DataFrame(evidence["contributions"])
    if not effects.empty:
        effects["Signal"] = effects["feature"].map(readable_feature)
        effects["Score change (points)"] = effects["effect"] * 100
        effects["Direction"] = effects["effect"].map(lambda value: "Raised score" if value > 0 else "Lowered score")
        strongest = effects.iloc[0]
        st.write(f"**{strongest['Signal']}** {'raised' if strongest['effect'] > 0 else 'lowered'} the score most for this flow.")
        chart = alt.Chart(effects).mark_bar().encode(
            x="Score change (points):Q", y=alt.Y("Signal:N", sort=effects["Signal"].tolist()),
            color=alt.Color("Direction:N", scale=alt.Scale(domain=["Raised score", "Lowered score"], range=["#e6ad62", "#72dccc"])),
            tooltip=["Signal", "Score change (points)", "feature"],
        )
        st.altair_chart(chart, width="stretch")
        with st.expander("Exact tree-path contribution values"):
            st.dataframe(effects[["feature", "effect"]], hide_index=True, width="stretch")
            if "remaining_effect" in evidence:
                st.write(f"Starting score {evidence['baseline']:.6f} · remaining effects {evidence['remaining_effect']:+.6f}")
    st.caption(
        f"Starting score across forest roots: {evidence['baseline']:.4f}. "
        "These are the largest signed changes along the trees’ paths. "
        "Together, the path contributions explain how the fitted model reached this score."
    )


@st.cache_resource
def get_model(path, expected_sha, features):
    return load_verified(Path(path), expected_sha, list(features))


@st.cache_resource(show_spinner=False)
def get_hosted_model(url, expected_sha, features):
    return load_hosted_model(url, expected_sha, list(features))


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
        flagged = 0 if batch is None else int(batch[1]["predicted_label"].sum())
        st.caption(f"Batch outcome · {count + len(errors):,} rows received")
        totals = st.columns([1, 1, 1, 1.5])
        for column, label, value in zip(totals, ("Accepted", "Rejected", "Flagged", "Below threshold"),
                                        (count, len(errors), flagged, count - flagged)):
            column.metric(label, f"{value:,}")
        if not errors.empty:
            st.dataframe(errors, hide_index=True, width="stretch")
    if "flow_batch" in st.session_state:
        _, scores = st.session_state.flow_batch
        st.dataframe(scores, hide_index=True, width="stretch")
        st.download_button("Export scoring results", scores.to_csv(index=False), mime="text/csv",
                           file_name="sentinelai_scores.csv")
        open_section("Open review queue", "Review queue")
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
    with st.container(border=True):
        st.markdown("**Model finding**")
        st.write(f"{prediction.triage_label} · score {prediction.attack_score:.4f}")
        score_comparison(prediction.attack_score, prediction.decision_threshold)
        st.markdown("**Independent verification**")
        st.write("Compare the flow with the asset’s expected services and check exporter or endpoint logs. A flow record supplies neither packet contents nor a verified incident outcome.")
    st.markdown("**Analyst assessment**")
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
    with st.expander("Investigation report with evidence IDs"):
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
    st.write(f"**{report['tp']:,}** attacks flagged · **{report['fn']:,}** attacks missed · **{report['fp']:,}** false alerts")
    matrix = pd.DataFrame({"Actual": ["Benign", "Benign", "Attack", "Attack"],
                           "Decision": ["Below threshold", "Flagged", "Below threshold", "Flagged"],
                           "Count": [report[k] for k in ("tn", "fp", "fn", "tp")],
                           "Result": ["Correct", "Error", "Error", "Correct"]})
    confusion = alt.Chart(matrix).encode(x=alt.X("Decision:N", title="Model decision"), y=alt.Y("Actual:N", title="Benchmark label"))
    cells = confusion.mark_rect(cornerRadius=5).encode(
        color=alt.Color("Result:N", scale=alt.Scale(domain=["Correct", "Error"], range=["#244e55", "#6d4c28"]), legend=None),
        tooltip=["Actual", "Decision", "Count", "Result"],
    )
    counts = confusion.mark_text(color="#f4f8ff", fontSize=17).encode(text=alt.Text("Count:Q", format=","))
    st.altair_chart((cells + counts).properties(height=155), width="stretch")
    with st.expander("Default and tuned model comparison"):
        comparison = pd.read_csv(base / "reports/default_vs_tuned.csv")
        ap = comparison.rename(columns={"cv_ap_default": "Default", "cv_ap_tuned": "Tuned"})
        ap = ap.melt(id_vars="model", value_vars=["Default", "Tuned"], var_name="Configuration", value_name="Mean AP")
        st.altair_chart(alt.Chart(ap).mark_point(filled=True, size=95).encode(
            x=alt.X("Mean AP:Q", scale=alt.Scale(domain=[0.90, 1.0])), y="model:N", color="Configuration:N",
            tooltip=["model", "Configuration", "Mean AP"],
        ), width="stretch")
        st.caption("Mean average precision across the three frozen validation folds. The horizontal axis starts at 0.90.")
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
    importance["feature"] = importance["feature"].map(readable_feature)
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


def dashboard(base, artifact_path, report, contract, build):
    columns = contract["source_input_columns"]
    example = json.loads((base / "data/synthetic_examples.json").read_text())
    demo = json.loads((base / "data/reference_demo.json").read_text())
    model = None
    local_model = artifact_path.is_file()
    model_error = False
    try:
        if local_model:
            model = get_model(str(artifact_path), report["model_sha256"], tuple(columns))
        else:
            url = st.secrets.get("SENTINELAI_MODEL_URL")
            if url is not None:
                model = get_hosted_model(url, report["model_sha256"], tuple(columns))
    except StreamlitSecretNotFoundError:
        pass
    except (RequestException, HTTPError, ValueError, OSError, TypeError, KeyError, ImportError, EOFError):
        model_error = True
    with st.sidebar:
        st.subheader("SentinelAI")
        st.caption(f"Research workspace · {build}")
        section = st.radio("Workspace", SECTIONS, key="workspace", label_visibility="collapsed")
        st.divider()
        st.caption("Live inference · verified Task 3 model" if model is not None else "Public preview · recorded synthetic results")
    st.caption(f"SENTINELAI  /  {section.upper()}  /  {build}")
    if model_error:
        st.warning("Live scoring is unavailable because the model could not be verified. Guided examples use recorded results.")
    if section == "Overview":
        st.title("Network-flow triage")
        st.write("Review network-flow scores and inspect the evidence behind each model decision.")
        with st.container(border=True):
            st.markdown("**Start an investigation**")
            st.caption("Inspect the input, see how the model scored it, then record a review and export the findings.")
            open_section("Open guided investigation", "Guided demo", primary=True)
            if model is not None:
                open_section("Score a flow", "Flow analyzer")
                open_section("Score a batch", "Batch analysis")
            else:
                st.caption("Public preview · recorded synthetic results. Live scoring requires a verified model on the host.")
        st.subheader("Holdout benchmark")
        recall, false_alerts = st.columns(2)
        recall.metric("Labeled attacks flagged", f"{report['tp']:,} / {report['attacks']:,}")
        false_alerts.metric("Benign flows flagged", f"{report['fp']:,} / {report['fp']+report['tn']:,}")
        st.caption(f"Measured on {report['rows']:,} reserved NF-UNSW-NB15-v2 flows. Open Model assurance for reliability, errors and evaluation limits.")
        open_section("View model assurance", "Model assurance")
        with st.expander("Estimate daily review workload"):
            workload_simulator(report)
        st.link_button("Source and research", "https://github.com/ArsanyOsama/SentinelAI/tree/release/v1.0")
    elif section == "Guided demo":
        guided_demo(base, model, columns, inspect_flow, allow_private_cases=local_model)
    elif section == "Flow analyzer":
        flow_analyzer(model, columns, example, demo)
    elif section == "Batch analysis":
        batch_analysis(model, columns, example)
    elif section == "Review queue":
        review_queue(model)
    elif section == "Model assurance":
        science, checks = st.tabs(["Benchmark results", "Verification and limits"])
        with checks:
            st.subheader("Verification and scope")
            st.write("**Scientific verification** · Frozen replay reconciled 250,000 original Task 3 predictions, the fixed threshold and five reload examples.")
            st.write("**Software verification** · Local smoke tests cover validated scoring, malformed rows, report evidence, review isolation and exports.")
            st.write("**Open checks** · Independent-network performance, score calibration and sustained cloud scoring remain unverified.")
            st.caption("Single Windows process, Python 3.11.9. Warm batch repeats the same synthetic example. Measurements exclude browser and upload time.")
            st.table(pd.DataFrame({"Measured item": ["Model file", "Verify and load", "Working set before / after load",
                                                     "Single flow (cold)", "1,000 flows (warm)", "One explanation"],
                                   "Local measurement": ["2.29 MB", "0.72 s", "145 / 171 MiB", "0.29 s", "0.25 s", "0.60 s"]}))
        with science:
            model_intelligence(base, report, demo)
    else:
        st.subheader("From traffic measurements to a review decision")
        st.write("Task 1 checked source quality. Task 2 defined 32 raw fields and 66 row features. "
                 "Task 3 fitted preprocessing on training partitions, producing 400 model inputs in the winner.")
        dictionary = pd.read_csv(base / "data/feature_dictionary.csv").set_index("feature")
        st.dataframe(dictionary.loc[columns].reset_index(), hide_index=True, width="stretch")
        st.caption("Address identifiers and ground truth stay outside the model. Duration and dependent rates were "
                   "deferred after observing the zero-heavy duration field.")
        st.link_button("View dataset source", "https://www.cyber.uq.edu.au/node/824#nf-unsw-nb15-v2")
