"""Guided cases and a workload estimate based on the frozen UNSW benchmark."""
import json
import os
from pathlib import Path

import pandas as pd
import streamlit as st

from sentinelai.inference import MANIFEST, explain_flow
from sentinelai.investigation import report_text
from sentinelai.validation import validate

DECISIONS = {
    "TP": "Correct alert · labeled attack",
    "TN": "Correct pass · labeled benign",
    "FP": "False alert · labeled benign",
    "FN": "Missed attack · labeled attack",
}


def guided_demo(base, model, columns, show_flow, allow_private_cases=False):
    st.title("Guided investigation")
    st.caption("1  Validate input  /  2  Inspect preparation and model evidence  /  3  Review and export")
    collection = json.loads((base / "data/guided_examples.json").read_text(encoding="utf-8"))
    if collection["model_sha256"] != MANIFEST["sha256"]:
        st.error("The demo cases belong to a different model version.")
        return
    scenarios = {item["name"]: (item["flow"], item["evidence"], None) for item in collection["examples"]}
    private_file = os.getenv("SENTINELAI_PRIVATE_CASES")
    if model is not None and private_file and allow_private_cases:
        try:
            private = json.loads(Path(private_file).read_text(encoding="utf-8"))
            for item in private:
                reason = item["reason"]
                if reason in DECISIONS:
                    scenarios[DECISIONS[reason]] = (item["flow"], item["explanation"], item)
        except (OSError, ValueError, TypeError, KeyError):
            st.warning("The local benchmark case file could not be read. Synthetic cases are available.")

    case_name = st.selectbox("Case to investigate", list(scenarios))
    flow, saved, benchmark_case = scenarios[case_name]
    st.caption("Private UNSW holdout example · benchmark labels describe the dataset."
               if benchmark_case else "Synthetic input · this example has no ground-truth attack label.")
    try:
        rows = validate(pd.DataFrame([flow]), columns)
        evidence = explain_flow(model, rows) if model is not None else saved
    except (ValueError, TypeError, KeyError):
        st.error("The example could not be validated and explained.")
        return
    if abs(saved["score"] - evidence["score"]) > 1e-8:
        st.error("The example score differs from the verified reference.")
        return

    origin = "Live inference from the verified model" if model is not None else "Recorded inference from the verified model"
    st.markdown("**1. Input validation**")
    st.success(f"Passed validation · {len(columns)} compatible fields")
    st.caption(origin)
    score, threshold = evidence["score"], MANIFEST["threshold"]
    st.markdown("**2. Prepared flow and model evidence**")
    show_flow(rows.iloc[0], score, threshold, evidence)

    st.subheader("3. Analyst review and export")
    if benchmark_case:
        st.write(f"**Benchmark label** · {'Attack' if benchmark_case['label'] == 1 else 'Benign'}")
    st.write("**Analyst check** · Compare the flow with expected services and independent exporter or endpoint logs.")
    st.write("**Unknowns** · The flow summary has no packet contents or endpoint evidence. An analyst must corroborate a flag.")
    with st.container(border=True):
        st.markdown("**Analyst assessment**")
        disposition = st.selectbox("Demo disposition", ["Unreviewed", "Needs investigation", "Closed after review"],
                                   key=f"guided-{case_name}")
        note = st.text_area("Demo notes", max_chars=500, key=f"guided-note-{case_name}")
    case_id = f"guided-{list(scenarios).index(case_name)+1:02d}"
    prediction = {"flow_id": case_id, "batch_id": "guided-demo", "attack_score": score,
                  "decision_threshold": threshold, "model_version": MANIFEST["model_version"],
                  "contract_version": MANIFEST["contract_version"],
                  "triage_label": "Flagged for review" if score >= threshold else "Benign prediction"}
    export = f"{origin}\nCase type: {'private benchmark' if benchmark_case else 'synthetic'}\n"
    if benchmark_case:
        export += f"Benchmark label: {'Attack' if benchmark_case['label'] == 1 else 'Benign'}\n"
    export += report_text(prediction, rows.iloc[0], evidence, disposition, note)
    st.download_button("Download guided evidence report", export, file_name=f"sentinelai-{case_id}.txt", mime="text/plain")


def estimate_workload(total, prevalence, recall, false_positive_rate):
    attacks = total * prevalence
    detected = attacks * recall
    false_alerts = (total - attacks) * false_positive_rate
    return {"detected": detected, "false_alerts": false_alerts, "missed": attacks - detected,
            "review_load": detected + false_alerts}


def workload_simulator(reference):
    st.subheader("Estimate alert workload")
    st.write("See how the amount of traffic and the assumed attack rate affect the volume an analyst would review.")
    a, b = st.columns(2)
    volume = a.number_input("Flows per day", min_value=1000, max_value=100_000_000, value=100_000, step=1000)
    prevalence = b.number_input("Assumed attacks per 100 flows", min_value=0.0, max_value=100.0,
                                value=0.5, step=0.1, format="%.2f")
    estimate = estimate_workload(volume, prevalence / 100, reference["recall"], reference["false_positive_rate"])
    first, second, third = st.columns(3)
    first.metric("Flows flagged for review", f"{estimate['review_load']:,.1f}")
    second.metric("Benign flows flagged", f"{estimate['false_alerts']:,.1f}")
    third.metric("Attacks missed", f"{estimate['missed']:,.1f}")
    st.caption(f"Scenario estimate · Assumes the UNSW recall ({reference['recall']:.2%}) and false-positive rate "
               f"({reference['false_positive_rate']:.3%}) transfer to your traffic. This assumption has not been tested. "
               "The numbers represent expected daily counts under the selected assumptions.")
