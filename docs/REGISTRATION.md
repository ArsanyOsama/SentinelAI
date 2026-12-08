# Course registration handover

| Form field | Value |
|---|---|
| Project title | SentinelAI |
| Task type | Classification, supervised benign versus attack |
| Dataset | NF-UNSW-NB15-v2 |
| Dataset link | [University of Queensland source](https://www.cyber.uq.edu.au/node/824#nf-unsw-nb15-v2) |
| GitHub repository | [ArsanyOsama/SentinelAI](https://github.com/ArsanyOsama/SentinelAI) |
| Streamlit app | [SentinelAI public dashboard](https://sentinelai-arsanyosama.streamlit.app/) |

SentinelAI helps security analysts prioritize network flows for review by classifying them as benign or attack traffic from measured flow features. The dashboard starts with a synthetic flow scored by the approved Task 3 model and shows its raw measurements, engineered features, score and explanation. Model-enabled scoring accepts CSV inputs, displays flagged flows and exports results. The review record, reliability report and independent evaluation have separate release checks. [Product phases](PHASES.md)

## Phase 0 registration audit

| Check | Evidence |
|---|---|
| Repository and handover | Pushed source notebooks, versioned data contract, dependency pins, rubric assessment and product requirements. Raw data, private model files and secrets stay outside Git. |
| Starter preview | Provides a worked flow, feature and pipeline documentation, global and local explanations, and a separate benchmark view. |
| Local inference | The Phase 0 smoke test passed on a clean checkout. It checked four invalid inputs and reproduced the reference score with the approved model and synthetic input. |
| Reviewer access | GitHub reports the repository as public. Streamlit reports the app as public and searchable. |
| Hosted preview | Verified on 8 December 2026. Streamlit uses `main`, root `streamlit_app.py` and Python 3.12. The flow view, pipeline and benchmark tabs loaded. Public visitors can inspect a saved synthetic flow result. Live CSV scoring requires the approved model on the host. |

The registration form marks GitHub and Streamlit as optional. The published dataset link and classification task are ready for the form. See the [Phase 0 gate](PHASES.md#phase-0--establish-the-engineering-baseline) for engineering status.
