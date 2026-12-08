"""Streamlit views for the network-flow triage demo."""
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from sentinelai.inference import explain_flow, load_verified, score_batch
from sentinelai.validation import validate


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


def dashboard(base, artifact_path, report, contract):
    columns = contract["source_input_columns"]
    example = json.loads((base / "data" / "synthetic_examples.json").read_text(encoding="utf-8"))
    demo = json.loads((base / "data" / "reference_demo.json").read_text(encoding="utf-8"))
    if demo["model_sha256"] != report["model_sha256"]:
        raise ValueError("The example and benchmark reference different model artifacts.")
    triage, methods, benchmark = st.tabs(["Flow triage", "Features & pipeline", "Benchmark"])
    with triage:
        st.subheader("Inspect a network flow")
        default_row = pd.Series(example[0], name="Synthetic example")
        if artifact_path.is_file():
            st.caption("Live scoring is enabled with the verified Task 3 pipeline.")
            use_example = st.checkbox("Use the synthetic example", value=True, key="sample_mode")
            file = st.file_uploader("Upload a CSV of up to 1,000 network-flow records",
                                    type=["csv"], disabled=use_example)
            st.download_button("Download the 32-field CSV template",
                               pd.DataFrame(columns=columns).to_csv(index=False),
                               file_name="sentinelai_input_template.csv")
            if st.button("Score flows", type="primary", disabled=not use_example and file is None):
                st.session_state.pop("flow_batch", None)
                try:
                    if file is not None and not use_example and file.size > 2_000_000:
                        raise ValueError("The CSV must be under 2 MB.")
                    frame = pd.DataFrame(example) if use_example else pd.read_csv(file, nrows=1001)
                    rows = validate(frame, columns)
                    artifact = get_model(str(artifact_path), report["model_sha256"], tuple(columns))
                    st.session_state["flow_batch"] = (rows, score_batch(artifact, rows))
                except (ValueError, TypeError, OSError, KeyError, ImportError) as exc:
                    st.error(str(exc))
        else:
            st.info("Public preview · Explore a saved result for this synthetic flow. CSV scoring needs a provisioned model.")
        batch = st.session_state.get("flow_batch") if artifact_path.is_file() else None
        if batch is not None:
            rows, scores = batch
            visible = scores.sort_values("attack_score", ascending=False)
            if st.toggle("Show flagged flows only"):
                visible = visible.loc[visible["triage_label"].eq("Flagged for review")]
            st.dataframe(visible, hide_index=True, width="stretch")
            st.download_button("Export scoring results", visible.to_csv(index=False),
                               file_name="sentinelai_scores.csv", disabled=visible.empty)
            if not visible.empty:
                idx = st.selectbox("Inspect a flow", visible.index,
                                   format_func=lambda i: scores.loc[i, "flow_id"])
                try:
                    model = get_model(str(artifact_path), report["model_sha256"], tuple(columns))
                    evidence = explain_flow(model, rows.iloc[[idx]])
                    inspect_flow(rows.iloc[idx], scores.loc[idx, "attack_score"], report["threshold"], evidence)
                except (ValueError, TypeError, OSError, KeyError, ImportError) as exc:
                    st.error(str(exc))
        else:
            st.caption("Synthetic example · scored in advance by the verified reference model")
            inspect_flow(default_row, demo["score"], report["threshold"], demo)
    with methods:
        st.subheader("From traffic measurements to a review decision")
        st.write("SentinelAI classifies summarized network flows. The input contract describes traffic volume, direction, "
                 "packet sizes, TTL, protocols, ports and TCP flags.")
        st.markdown("**Task 1 · Validate the source** → **Task 2 · Build the features** → **Task 3 · Apply the fitted forest**")
        st.dataframe(pd.DataFrame({"Source input": columns}), hide_index=True, width="stretch")
        st.subheader("What mattered across the reference forest")
        importance = pd.DataFrame(demo["global_importance"])
        importance["feature"] = importance["feature"].map(display_name)
        st.bar_chart(importance, x="feature", y="importance", horizontal=True, color="#72dccc")
        st.caption("Impurity-based importance across fitted trees. Correlated inputs can share or shift apparent importance.")
    with benchmark:
        st.subheader("Reserved UNSW benchmark")
        st.write(f"Tuned Random Forest · {report['rows']:,} reserved flows · same-source evaluation")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Average precision", f"{report['average_precision']:.4f}")
        c2.metric("Attack recall", f"{report['recall']:.2%}")
        c3.metric("Attack precision", f"{report['precision']:.2%}")
        c4.metric("False-positive rate", f"{report['false_positive_rate']:.3%}")
        st.dataframe(pd.DataFrame(
            [[report["tn"], report["fp"]], [report["fn"], report["tp"]]],
            index=["Actual benign", "Actual attack"],
            columns=["Predicted benign", "Predicted attack"],
        ), width="stretch")
        st.write(f"The reference run caught **{report['tp']:,} attacks**, missed **{report['fn']:,}**, "
                 f"and raised **{report['fp']:,} false alerts**.")
        st.link_button("View dataset source", "https://www.cyber.uq.edu.au/node/824#nf-unsw-nb15-v2")
