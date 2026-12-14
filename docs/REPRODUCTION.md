# Reproduction and artifact access

The bundled notebooks contain source cells without saved outputs. The completed reference and its results remain in the original Colab/Drive workspace.

1. Obtain the reviewed NF-UNSW-NB15-v2 source and its feature dictionary through the [official dataset page](https://www.cyber.uq.edu.au/node/824). Record source URL, archive/version and permitted use. The reviewed CSV SHA-256 is `05019e3ac8d55b3f074f9f042623bbbb1af2527b8b78558c69353ccb2ccefa3f`.
2. Use the notebook-specific settings to point Task 1 at the source and retain its sampled row-offset evidence. Run Task 2 on the corresponding cleaned handover and retain the feature contract and fitted schema.
3. Use `reproduction/task3/task3_data.py` with the verified source and Task 1 handover when rebuilding the frozen data. The Task 3 Colab notebooks are authored for the existing `MyDrive/SentinelAI/task3` folder. They expect the eligible Parquet, partition manifest, split report, feature contract and input checksums under that path. The original also needs project helpers in that folder. The inline notebook defines its training steps directly.
4. Use the completed original notebook to establish the measured baseline. A repeat on the same reserved rows measures reproducibility. An independent source is required for an independent transfer claim.
5. Put the original `winner.joblib` obtained through the approved course/team workspace in the ignored `artifacts/` directory for app scoring. Preserve `reproduction/task2/task2_tools.py` for the custom transformer. The app checks the known model fingerprint before deserializing.

The app requirements cover the starter. Set up a separate environment for notebook runtime dependencies and use the version pins and runtime records in each experiment.

## Release candidate checks

Open `SentinelAI_Master_Defense.ipynb` with Jupyter launched from the repository root. The default mode loads saved reports and uses the verified model when `SENTINELAI_MODEL_PATH` points to it. The full reproduction path opens the original notebooks and leaves fitting under explicit operator control. `SENTINELAI_PRIVATE_CASES` can point to the private, row-level case file.

Use `python scripts/smoke_app.py` from the repository root to check the preview, or `python scripts/smoke_app.py --with-model` with the approved artifact provisioned. `python scripts/audit_holdout.py --help` describes the frozen replay and the optional `--predictions` and `--raw-csv` checks. Keep the output directory private. Only reviewed aggregate reports belong under `reports/`.
