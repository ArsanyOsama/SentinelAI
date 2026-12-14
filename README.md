# SentinelAI

SentinelAI helps security analysts prioritize network flows for review. It classifies a flow as benign or attack-labelled, using network measurements rather than addresses or ground-truth attack names as inputs.

The current benchmark is **NF-UNSW-NB15-v2**. The selected Random Forest was fitted on **2,140,275** eligible flows and scored on **250,000** reserved same-source flows. At the validation-selected threshold, it caught **8,650** attacks, missed **234** and raised **501** false alerts. See the [official dataset page](https://www.cyber.uq.edu.au/node/824) and [assessment](docs/ASSESSMENT.md).

## Start the app

[Open the public SentinelAI dashboard](https://sentinelai-arsanyosama.streamlit.app/) to inspect the worked flow, feature pipeline and reference benchmark.

The public dashboard is the hosted preview. The v1.0 release candidate adds local single-flow and batch scoring, a review queue, evidence reports, reliability analysis and a master defense notebook. [Release audit](docs/RELEASE.md)

Install Python 3.11 or 3.12 and run these commands from the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run streamlit_app.py
```

The local address is `http://localhost:8501`. The dashboard opens on a synthetic flow scored in advance by the reference forest. It shows raw measurements, selected engineered features and the score changes along that flow's tree paths. For live CSV scoring, provision the approved Task 3 artifact at `artifacts/winner.joblib` or point the deployment environment's `SENTINELAI_MODEL_PATH` to its file. The app checks SHA-256 and the feature contract before using it. The results are attack scores, and calibration has not yet been assessed.

The public deployment uses branch `main`, the root `streamlit_app.py` entry point, and Python 3.12. The entry point loads the dashboard views and resolves paths to the input contract and benchmark files. The public preview displays a saved score and explanation. Live scoring on the host requires provisioning the verified model in the deployment environment. [Official deployment instructions](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy)

## Project map

| Path | Purpose |
|---|---|
| `streamlit_app.py`, `sentinelai/` | Starter interface and input validation |
| `SentinelAI_Master_Defense.ipynb`, `reproduction/` | Defense notebook, original Task 1–3 source and reproduction helpers |
| `data/` | Feature contract and synthetic example |
| `reports/` | Small benchmark summaries and course checklist evidence |
| `docs/` | Readiness assessment, phased checklist, and reproduction guide |

[Completed Task 3 evidence](https://colab.research.google.com/drive/1Fbkci570MvOPBNv6L-D00MzMb8gF3fpA) · [Registration handover](docs/REGISTRATION.md) · [Product definition](docs/PRODUCT.md) · [Product phases](docs/PHASES.md) · [Reproduction guide](docs/REPRODUCTION.md)
