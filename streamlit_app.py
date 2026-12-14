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

st.set_page_config(page_title="SentinelAI", layout="wide")
st.title("SentinelAI")
st.caption("Network intrusion research workspace")

dashboard(BASE, ARTIFACT, REPORT, CONTRACT)
