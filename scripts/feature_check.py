"""Compare two bounded development fits on frozen Task 3 folds 0–2."""
import argparse
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.inspection import permutation_importance
from sklearn.metrics import average_precision_score

from audit_holdout import INPUT_HASHES, ROOT, digest, load_inputs, write_json
from task3_models import default_pipelines


def compare(args):
    for name, expected in INPUT_HASHES.items():
        if digest(args.inputs / name) != expected:
            raise ValueError(f"Unexpected SHA-256 for {name}.")
    manifest = pd.read_parquet(args.inputs / "partition_manifest.parquet")
    folds = manifest["validation_fold"].to_numpy()
    rng = np.random.default_rng(42)
    fit_positions = rng.choice(np.flatnonzero(folds > 0), 40_000, replace=False)
    validation_positions = rng.choice(np.flatnonzero(folds == 0), 8_000, replace=False)
    contract = json.loads((ROOT / "data/feature_contract.json").read_text())
    columns = contract["source_input_columns"]
    selected = np.zeros(len(manifest), dtype=bool)
    selected[fit_positions] = selected[validation_positions] = True
    x, y, _ = load_inputs(args.inputs / "eligible_inputs.parquet", manifest, columns, selected)
    fit = folds[selected] > 0
    x_fit, x_valid = x.loc[fit], x.loc[~fit]
    y_fit, y_valid = y[fit], y[~fit]

    engineered = default_pipelines(contract)["Random Forest"]
    engineered.set_params(model__n_estimators=40, model__max_depth=16, model__min_samples_leaf=10, model__n_jobs=1)
    reduced = clone(engineered)
    # Remove new measurements derived from multiple fields and the added flags.
    # Basic per-field log transforms, category encodings and imputers still run in both fits.
    preprocess = reduced.named_steps["prepare"].named_steps["preprocess"]
    changes = {"log1p_total_bytes", "log1p_total_packets", "packet_balance", "log1p_out_in_byte_ratio",
               "log1p_out_byte_share", "log1p_in_mean_packet_bytes", "log1p_out_mean_packet_bytes",
               "log1p_retrans_in_byte_fraction", "log1p_retrans_out_byte_fraction", "cat_src_port_band",
               "cat_dst_port_band", "cat_dst_known_port"}
    removed = changes | set(contract["feature_roles"]["binary"])
    retained = [(name, transform, [column for column in fields if column not in removed])
                for name, transform, fields in preprocess.transformers]
    preprocess.set_params(transformers=[step for step in retained if step[2]])
    results = []
    for name, pipeline in [("Full engineering", engineered), ("Reduced engineering", reduced)]:
        start = perf_counter()
        pipeline.fit(x_fit, y_fit)
        score = pipeline.predict_proba(x_valid)[:, 1]
        results.append({"variant": name, "validation_ap": average_precision_score(y_valid, score),
                        "fit_and_score_seconds": perf_counter() - start})
    # Validation-only permutation on the development forest, never the Task 3 winner or final test set.
    perm_rows = rng.choice(len(x_valid), 2_000, replace=False)
    importance = permutation_importance(engineered, x_valid.iloc[perm_rows], y_valid[perm_rows],
                                        scoring="average_precision", n_repeats=2, random_state=42, n_jobs=1)
    order = np.argsort(-importance.importances_mean)[:8]
    report = {"design": "Fixed seed 42; fit subset from folds 1–2; validation subset from fold 0; 40 trees",
              "fit_rows": int(fit.sum()), "validation_rows": int((~fit).sum()), "validation_attacks": int(y_valid.sum()),
              "removed_features": sorted({field for _, _, names in engineered.named_steps["prepare"].named_steps[
                  "preprocess"].transformers for field in names if field in removed}), "results": results,
              "permutation_sample_rows": 2000, "permutation_repeats": 2,
              "validation_permutation": [{"raw_feature": columns[i], "mean_ap_drop": importance.importances_mean[i],
                                          "std_ap_drop": importance.importances_std[i]} for i in order]}
    write_json(args.output, report)
    print(pd.DataFrame(results).to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    compare(parser.parse_args())
