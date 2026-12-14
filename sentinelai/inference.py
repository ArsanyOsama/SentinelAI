"""Read-only inference and exact path evidence for the reference forest."""
import hashlib
from io import BytesIO
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import joblib
import numpy as np
import pandas as pd
import requests
import sklearn

MANIFEST = json.loads((Path(__file__).resolve().parents[1] / "data/model_manifest.json").read_text())


def load_verified(path, expected_sha, columns):
    if path.stat().st_size != MANIFEST["artifact_bytes"]:
        raise ValueError("Model file size differs from the reviewed reference.")
    return load_verified_bytes(path.read_bytes(), expected_sha, columns)


def load_hosted_model(url, expected_sha, columns):
    """An operator-supplied private object URL, never a visitor input."""
    destination = urlsplit(url)
    if destination.scheme != "https" or not destination.hostname or destination.username is not None:
        raise ValueError("A private HTTPS model URL is required.")
    maximum = MANIFEST["artifact_bytes"]
    with requests.get(url, stream=True, timeout=(4, 10), allow_redirects=False) as response:
        if response.status_code != 200:
            raise ValueError("The approved model object is unavailable.")
        model_bytes = response.raw.read(maximum + 1)
    return load_verified_bytes(model_bytes, expected_sha, columns)


def load_verified_bytes(model_bytes, expected_sha, columns):
    if sklearn.__version__ != MANIFEST["scikit_learn"]:
        raise ValueError("The model needs the scikit-learn version pinned in requirements.txt.")
    if expected_sha != MANIFEST["sha256"] or len(model_bytes) != MANIFEST["artifact_bytes"]:
        raise ValueError("Model configuration or file size differs from the reviewed reference.")
    if hashlib.sha256(model_bytes).hexdigest() != expected_sha:
        raise ValueError("Model fingerprint differs from the reviewed reference.")
    helper = Path(__file__).resolve().parents[1] / "reproduction" / "task2"
    if str(helper) not in sys.path:
        sys.path.insert(0, str(helper))
    artifact = joblib.load(BytesIO(model_bytes))
    if artifact["input_features"] != columns or len(columns) != MANIFEST["raw_features"]:
        raise ValueError("Model inputs differ from the app feature contract.")
    if (list(artifact["pipeline"].classes_) != [0, MANIFEST["positive_class"]]
            or artifact["selection"]["threshold"] != MANIFEST["threshold"]
            or len(artifact["processed_feature_names"]) != MANIFEST["transformed_features"]):
        raise ValueError("Fitted model dimensions, classes or threshold differ from the manifest.")
    # Keep floating-point summation order stable and bound hosting CPU use.
    artifact["pipeline"].named_steps["model"].n_jobs = 1
    return artifact


def score_batch(artifact, rows):
    pipeline = artifact["pipeline"]
    scores = pipeline.predict_proba(rows)[:, list(pipeline.classes_).index(MANIFEST["positive_class"])]
    if not np.isfinite(scores).all() or not ((0 <= scores) & (scores <= 1)).all():
        raise ValueError("The reference model returned an invalid score.")
    threshold = float(artifact["selection"]["threshold"])
    batch_id = uuid4().hex
    return pd.DataFrame({
        "batch_id": batch_id,
        "flow_id": [f"{batch_id}-{i:04d}" for i in range(1, len(rows) + 1)],
        "model_version": MANIFEST["model_version"],
        "contract_version": MANIFEST["contract_version"],
        "preprocessing_version": MANIFEST["preprocessing_version"],
        "predicted_label": (scores >= threshold).astype(int),
        "attack_score": scores,
        "decision_threshold": threshold,
        "triage_label": np.where(scores >= threshold, "Flagged for review", "Benign prediction"),
    })


def explain_flow(artifact, row):
    """Sum child-minus-parent attack fractions along each tree's actual path."""
    if len(row) != 1:
        raise ValueError("Select one flow to explain.")
    pipeline = artifact["pipeline"]
    prepare = pipeline.named_steps["prepare"]
    forest = pipeline.named_steps["model"]
    encoded = prepare.transform(row)
    values = (encoded.toarray() if hasattr(encoded, "toarray") else encoded).ravel().astype(np.float32)
    names = artifact["processed_feature_names"]
    if len(values) != len(names):
        raise ValueError("Transformed feature names and matrix width differ.")
    index = list(forest.classes_).index(1)
    contributions = np.zeros(len(names))
    baseline = 0.0
    for estimator in forest.estimators_:
        tree = estimator.tree_
        fractions = tree.value[:, 0, index] / tree.value[:, 0, :].sum(axis=1)
        baseline += fractions[0]
        node = 0
        while tree.children_left[node] != tree.children_right[node]:
            feature = tree.feature[node]
            left, right = tree.children_left[node], tree.children_right[node]
            child = left if float(values[feature]) <= tree.threshold[node] else right
            contributions[feature] += fractions[child] - fractions[node]
            node = child
    count = len(forest.estimators_)
    baseline /= count
    contributions /= count
    score = float(pipeline.predict_proba(row)[0, index])
    if not np.isclose(baseline + contributions.sum(), score, rtol=0, atol=1e-8):
        raise ValueError("The path explanation did not reconcile with the model score.")
    ranking = np.argsort(-np.abs(contributions), kind="stable")
    table = [{"feature": names[i], "effect": float(contributions[i])}
             for i in ranking[:8] if contributions[i] != 0]
    global_order = np.argsort(-forest.feature_importances_, kind="stable")[:8]
    global_table = [{"feature": names[i], "importance": float(forest.feature_importances_[i])}
                    for i in global_order]
    engineered = prepare.named_steps["row_features"].transform(row).iloc[0]
    examples = engineered.reindex(["log1p_total_bytes", "log1p_total_packets", "packet_balance",
                                    "no_out_packets", "cat_protocol", "cat_dst_port_band"])
    return {
        "baseline": baseline, "score": score, "transformed_width": len(names),
        "contributions": table, "global_importance": global_table,
        "contribution_sum": float(contributions.sum()),
        "remaining_effect": float(contributions.sum() - sum(item["effect"] for item in table)),
        "engineered_examples": examples.astype("string").to_dict(),
    }
