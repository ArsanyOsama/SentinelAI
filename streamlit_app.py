"""SentinelAI network-flow triage dashboard."""
import json
import os
from pathlib import Path

import streamlit as st

from sentinelai.dashboard import dashboard

BASE = Path(__file__).resolve().parent
ARTIFACT = Path(os.environ.get("SENTINELAI_MODEL_PATH", BASE / "artifacts" / "winner.joblib"))
REPORT = json.loads((BASE / "reports" / "reference_metrics.json").read_text(encoding="utf-8"))
CONTRACT = json.loads((BASE / "data" / "feature_contract.json").read_text(encoding="utf-8"))

st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
      .sentinel-hero {
        background: linear-gradient(115deg, #0c203a 0%, #133752 58%, #146059 100%);
        color: #f1f7ff;
        border: 1px solid #3b6b78;
        border-radius: 20px;
        padding: clamp(1.35rem, 4vw, 2.65rem);
        margin: .25rem 0 1.3rem;
      }
      .sentinel-hero h1 {
        color: inherit;
        font-size: clamp(2.3rem, 6vw, 4rem);
        padding: .2rem 0 .4rem;
        letter-spacing: -.045em;
      }
      .sentinel-hero p {
        max-width: 43rem;
        color: #daedf4;
        margin: 0;
        font-size: 1.05rem;
      }
      .sentinel-hero .preview-label {
        font-size: .76rem;
        color: #a8f2e4;
        letter-spacing: .07em;
        font-weight: 650;
        text-transform: uppercase;
      }
    </style>
    <header class="sentinel-hero">
      <p class="preview-label">Course project preview</p>
      <h1>SentinelAI</h1>
      <p>Inspect a network flow, see how the pipeline transforms it, and review the model’s reasons for flagging it.</p>
    </header>
    """,
    unsafe_allow_html=True,
)

dashboard(BASE, ARTIFACT, REPORT, CONTRACT)
