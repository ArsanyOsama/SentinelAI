"""SentinelAI starter for network analysts."""
import hashlib
import json
from pathlib import Path
import sys

import pandas as pd
import streamlit as st

BASE = Path(__file__).resolve().parent
ARTIFACT = BASE / "artifacts" / "winner.joblib"
REPORT = json.loads((BASE / "reports" / "reference_metrics.json").read_text(encoding="utf-8"))
CONTRACT = json.loads((BASE / "data" / "feature_contract.json").read_text(encoding="utf-8"))
INPUTS = CONTRACT["source_input_columns"]

st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
st.title("SentinelAI")
st.caption("Network-flow triage for security analysts")
evidence, demo = st.tabs(["Benchmark evidence", "Score flow records"])

with evidence:
    st.subheader("Reserved UNSW test")
    st.write("Tuned Random Forest · 250,000 reserved flows · same-source evaluation")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Average precision", f"{REPORT['average_precision']:.4f}")
    c2.metric("Attack recall", f"{REPORT['recall']:.2%}")
    c3.metric("Attack precision", f"{REPORT['precision']:.2%}")
    c4.metric("False-positive rate", f"{REPORT['false_positive_rate']:.3%}")
    st.dataframe(pd.DataFrame(
        [[REPORT["tn"], REPORT["fp"]], [REPORT["fn"], REPORT["tp"]]],
        index=["Actual benign", "Actual attack"],
        columns=["Predicted benign", "Predicted attack"],
    ))
    st.write(f"The model flagged {REPORT['tp']:,} attacks, missed {REPORT['fn']:,}, "
             f"and raised {REPORT['fp']:,} false alerts at the validation-selected threshold.")
    st.caption("Scores from this experiment describe NF-UNSW-NB15-v2. "
               "The final reliability and explanation analyses are tracked in the project checklist.")


@st.cache_resource
def load_reference_model(_artifact_hash):
    import joblib

    # The saved notebook artifact imports its transformer by this module name.
    sys.path.insert(0, str(BASE / "reproduction" / "task2"))
    artifact = joblib.load(ARTIFACT)
    if artifact["input_features"] != INPUTS:
        raise ValueError("Model inputs do not match the app feature contract.")
    return artifact


with demo:
    st.subheader("Score NF-UNSW-NB15-v2 feature rows")
    st.write("Provide the 32 source measurements from the feature contract. The app returns an attack score and a triage label.")
    template = pd.DataFrame(columns=INPUTS).to_csv(index=False)
    example = json.loads((BASE / "data" / "synthetic_examples.json").read_text(encoding="utf-8"))
    st.download_button("Download CSV template", template, file_name="sentinelai_input_template.csv")
    use_example = st.checkbox("Use the synthetic example")
    upload = st.file_uploader("Upload a CSV of up to 1,000 rows", type=["csv"], disabled=use_example)
    if not ARTIFACT.is_file():
        st.info("This deployment shows benchmark evidence. Scoring is available in a local checkout with the verified Task 3 model.")
    elif st.button("Score flows", disabled=not use_example and upload is None):
        try:
            from sentinelai.validation import validate

            actual_hash = hashlib.sha256(ARTIFACT.read_bytes()).hexdigest()
            if actual_hash != REPORT["model_sha256"]:
                raise ValueError("The fitted model fingerprint does not match the reviewed Task 3 artifact.")
            if upload is not None and not use_example and upload.size > 2_000_000:
                raise ValueError("The CSV must be under 2 MB.")
            frame = pd.DataFrame(example) if use_example else pd.read_csv(upload, nrows=1001)
            x = validate(frame, INPUTS)
            artifact = load_reference_model(actual_hash)
            pipeline = artifact["pipeline"]
            attack_index = list(pipeline.classes_).index(1)
            scores = pipeline.predict_proba(x)[:, attack_index]
            threshold = artifact["selection"]["threshold"]
            st.dataframe(pd.DataFrame({"attack_score": scores,
                                       "triage_label": ["Review" if s >= threshold else "Benign" for s in scores]}))
            st.caption(f"Decision threshold {threshold:.4f}. Attack scores have not been calibrated.")
        except (ValueError, TypeError, OSError, KeyError, ImportError) as exc:
            st.error(str(exc))
