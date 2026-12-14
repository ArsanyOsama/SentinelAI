"""Audit the frozen Task 3 holdout without fitting or changing the threshold."""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "reproduction/task3")]

from sentinelai.inference import explain_flow, load_verified
from task3_training import classification_scores, digest, load_inputs, probabilities, write_json

OFFSETS = "__row_offset"
INPUT_HASHES = {
    "eligible_inputs.parquet": "a42f9ccb37f03c3912463927f0d74881d6c87582fc506c2c4144637014fe41cf",
    "partition_manifest.parquet": "582ccdc432e8978fc0fd2d214556950504e633b4035b4290ca2d9ac0f808c535",
}


def raw_families(source, source_sha, offsets, labels):
    if digest(source) != source_sha:
        raise ValueError("Attack family metadata needs the exact reviewed source CSV.")
    chunks = pd.read_csv(source, usecols=["Attack", "Label"], chunksize=250_000)
    source_rows = pd.concat(chunks, ignore_index=True)
    aligned = source_rows.iloc[offsets]
    np.testing.assert_array_equal(aligned["Label"], labels)
    return aligned["Attack"].to_numpy()


def audit(args):
    reference = json.loads((ROOT / "reports/reference_metrics.json").read_text())
    contract = json.loads((ROOT / "data/feature_contract.json").read_text())
    for name, expected in INPUT_HASHES.items():
        if digest(args.inputs / name) != expected:
            raise ValueError(f"Unexpected SHA-256 for {name}.")
    manifest = pd.read_parquet(args.inputs / "partition_manifest.parquet")
    assert manifest[OFFSETS].is_unique
    assert set(manifest["validation_fold"]) == {-1, 0, 1, 2}
    assert manifest.groupby("flow_proxy")["validation_fold"].nunique().max() == 1
    holdout = manifest["validation_fold"].eq(-1)
    assert int((~holdout).sum()) == reference["fit_rows"]
    model = load_verified(args.model, reference["model_sha256"], contract["source_input_columns"])
    threshold = model["selection"]["threshold"]
    assert threshold == reference["threshold"] and model["fit_rows"] == reference["fit_rows"]
    x, labels, offsets = load_inputs(args.inputs / "eligible_inputs.parquet", manifest,
                                     model["input_features"], holdout)
    assert len(labels) == reference["rows"] and labels.sum() == reference["attacks"]
    with threadpool_limits(limits=2):
        scores = probabilities(model["pipeline"], x)
    decisions = scores >= threshold
    metrics = classification_scores(labels, scores, threshold)
    for key, value in metrics.items():
        if key in {"average_precision", "roc_auc"}:
            # Near-tied scores can be ordered differently across runtimes.
            np.testing.assert_equal(round(value, 4), round(reference[key], 4), err_msg=key)
        else:
            np.testing.assert_equal(value, reference[key], err_msg=key)
    mode = "Replayed from the verified fitted model and frozen holdout"
    prediction_sha = None
    if args.predictions:
        with np.load(args.predictions, allow_pickle=False) as saved:
            if json.loads(saved["metrics"].item())["model_sha256"] != reference["model_sha256"]:
                raise ValueError("This prediction checkpoint belongs to a different model.")
            np.testing.assert_array_equal(saved["offsets"], offsets)
            np.testing.assert_array_equal(saved["labels"], labels)
            np.testing.assert_array_equal(saved["predicted_labels"], decisions)
            np.testing.assert_allclose(saved["probabilities"], scores, rtol=1e-8, atol=1e-10)
        mode = "Original Task 3 prediction file checked against the frozen replay"
        prediction_sha = digest(args.predictions)
    replay = pd.read_csv(ROOT / "reports/reload_check.csv")
    indexed = pd.DataFrame({"score": scores, "decision": decisions}, index=offsets)
    checks = indexed.loc[replay["source_row_offset"]]
    np.testing.assert_allclose(checks["score"], replay["attack_probability"], rtol=1e-8, atol=1e-10)
    np.testing.assert_array_equal(checks["decision"], replay["predicted_label"])

    outcome = np.select([decisions & (labels == 1), decisions, labels == 1], ["TP", "FP", "FN"], "TN")
    results = pd.DataFrame({"score": scores, "label": labels, "outcome": outcome,
                            "protocol": x["PROTOCOL"].astype("Int64")})
    results["bin"] = pd.cut(scores, np.linspace(0, 1, 11), include_lowest=True,
                            labels=[f"{n / 10:.1f}–{(n+1) / 10:.1f}" for n in range(10)])
    reliability = results.groupby("bin", observed=True).agg(
        support=("label", "size"), mean_score=("score", "mean"), attack_fraction=("label", "mean"))
    distribution = results.groupby("outcome")["score"].describe(percentiles=[.05, .5, .95])
    protocol = results.groupby(["protocol", "outcome"], dropna=False).size().unstack(fill_value=0)
    protocol["support"] = protocol.sum(axis=1)
    summary = {"provenance": mode, "model_sha256": reference["model_sha256"],
               "prediction_sha256": prediction_sha, "raw_source_sha256": contract["source_sha256"],
               "threshold": threshold, "rows": len(x), "metrics": metrics,
               "brier_score": brier_score_loss(labels, scores), "five_row_replay": "passed",
               "reliability": reliability.reset_index().to_dict("records"),
               "score_distribution": distribution.reset_index().to_dict("records"),
               "protocol_support": json.loads(protocol.sort_values("support", ascending=False).reset_index().to_json(orient="records"))}
    if args.raw_csv:
        results["family"] = raw_families(args.raw_csv, contract["source_sha256"], offsets, labels)
        families = results.groupby(["family", "outcome"]).size().unstack(fill_value=0)
        families["support"] = families.sum(axis=1)
        summary["attack_family_support"] = families.reset_index().to_dict("records")

    cases = []
    cases_to_review = [(name, (results.loc[results.outcome.eq(name), "score"] -
                               results.loc[results.outcome.eq(name), "score"].median()).abs().idxmin())
                       for name in ("TP", "FP", "FN", "TN")]
    cases_to_review.append(("Closest to threshold", (results["score"] - threshold).abs().idxmin()))
    for reason, i in cases_to_review:
        evidence = explain_flow(model, x.iloc[[i]])
        cases.append({"reason": reason, "source_row_offset": int(offsets[i]), "label": int(labels[i]),
                      "outcome": outcome[i], "attack_score": float(scores[i]),
                      "flow": x.iloc[i].to_dict(), "explanation": evidence})
    args.output.mkdir(parents=True, exist_ok=True)
    write_json(args.output / "holdout_audit.json", summary)
    write_json(args.output / "private_cases.json", cases)
    print(f"Verified {len(x):,} frozen rows, five replay scores and five local explanations. "
          f"Brier score = {summary['brier_score']:.6f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="Private output folder for case evidence")
    parser.add_argument("--raw-csv", type=Path)
    parser.add_argument("--predictions", type=Path)
    audit(parser.parse_args())
