# SentinelAI

![SentinelAI UX.2.1 desktop overview](docs/screenshots/after-desktop.jpg)

Compare the previous [desktop](docs/screenshots/before-desktop.jpg) and [phone](docs/screenshots/before-mobile.jpg) layouts with the redesigned [phone overview](docs/screenshots/after-mobile.jpg). The before images show the hosted baseline. The after images show build UX.2.1 in a local browser running in recorded-preview mode.

SentinelAI helps security analysts prioritize network flows for review. It classifies a flow as benign or attack-labelled, using network measurements rather than addresses or ground-truth attack names as inputs.

The current benchmark is **NF-UNSW-NB15-v2**. The selected Random Forest was fitted on **2,140,275** eligible flows and scored on **250,000** reserved same-source flows. At the validation-selected threshold, it caught **8,650** attacks, missed **234** and raised **501** false alerts. See the [official dataset page](https://www.cyber.uq.edu.au/node/824) and [assessment](docs/ASSESSMENT.md).

## Start the app

[Open the public SentinelAI v1.0 preview](https://sentinelai-v1-arsanyosama.streamlit.app/) to inspect the guided flow, feature pipeline and reference benchmark.

Start with **Guided demo** to follow a synthetic flow through its input contract, fitted preprocessing, score and analyst review. **Model assurance** shows benchmark errors and reliability. **Overview** estimates alert workload under an assumed prevalence. The local release adds live single-flow and CSV scoring, session-scoped reviews and evidence exports. [Release audit](docs/RELEASE.md) · [Demo script](docs/DEMO.md)

```text
32 flow fields → validation → 66 row features → 400 fitted inputs → Random Forest score
                                                                          ↓
                                                       analyst review ← threshold + evidence
                                                              ↓
                                                       investigation export
```

Install Python 3.11 or 3.12 and run these commands from the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run streamlit_app.py
```

The local address is `http://localhost:8501`. The guide shows raw measurements, selected engineered features and changes along the flow's tree paths. For live scoring, provision the approved Task 3 artifact at `artifacts/winner.joblib` or point `SENTINELAI_MODEL_PATH` to its file. The app checks SHA-256 and the feature contract before use. Set `SENTINELAI_PRIVATE_CASES` locally only if you have the private academic case bundle. Scores remain uncalibrated.

The v1.0 deployment uses `release/v1.0`, the root `streamlit_app.py` entry point and Python 3.12. Public visitors can explore saved scores and explanations for synthetic flows. Cloud live scoring requires team approval and private model provisioning. See the [deployment and verification steps](docs/REPRODUCTION.md#controlled-cloud-inference). The original registration link still points to the [Phase 0 preview](https://sentinelai-arsanyosama.streamlit.app/).

## Project map

| Path | Purpose |
|---|---|
| `streamlit_app.py`, `sentinelai/` | Starter interface and input validation |
| `SentinelAI_Master_Defense.ipynb`, `reproduction/` | Defense notebook, original Task 1–3 source and reproduction helpers |
| `data/` | Feature contract and synthetic example |
| `reports/` | Small benchmark summaries and course checklist evidence |
| `docs/` | Readiness assessment, phased checklist, and reproduction guide |

[Completed Task 3 evidence](https://colab.research.google.com/drive/1Fbkci570MvOPBNv6L-D00MzMb8gF3fpA) · [Registration handover](docs/REGISTRATION.md) · [Product definition](docs/PRODUCT.md) · [Product phases](docs/PHASES.md) · [Reproduction guide](docs/REPRODUCTION.md)
