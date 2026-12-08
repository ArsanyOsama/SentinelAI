# Course registration handover

| Form field | Value |
|---|---|
| Project title | SentinelAI |
| Task type | Classification, supervised benign versus attack |
| Dataset | NF-UNSW-NB15-v2 |
| Dataset link | [University of Queensland source](https://www.cyber.uq.edu.au/node/824#nf-unsw-nb15-v2) |
| GitHub repository | [ArsanyOsama/SentinelAI](https://github.com/ArsanyOsama/SentinelAI), private and visible to invited reviewers |
| Streamlit app | Hosted URL pending. The local preview is for live demonstration from the development computer. |

SentinelAI helps security analysts prioritize network flows for review by classifying them as benign or attack traffic from measured flow features. This starter presents the verified benchmark evidence. Local scoring uses the approved Task 3 artifact. The full analyst review and explanation workflow is scheduled in the [product phases](PHASES.md).

## Phase 0 registration audit

| Check | Evidence |
|---|---|
| Repository and handover | Pushed source notebooks, versioned data contract, dependency pins, rubric assessment and product requirements. Raw data, private model files and secrets stay outside Git. |
| Starter preview | Contains project purpose, evaluation scope, verified metrics, confusion counts and a source link. |
| Local inference | The Stage 0 smoke script validates malformed inputs and runs the verified reference pipeline on a synthetic flow when the model is provisioned. |
| Reviewer access | GitHub stays private. A reviewer needs an invitation or another approved way to open the code. |
| Hosted preview | Open until Streamlit Community Cloud can access the private repository and a deployed preview is opened successfully. Do not put a localhost address in the registration form. |

The registration form marks GitHub and Streamlit as optional. The published dataset link and classification task are ready for the form. See the [Phase 0 gate](PHASES.md#phase-0--establish-the-engineering-baseline) for engineering status.
