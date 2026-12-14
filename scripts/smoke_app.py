"""Run the starter's acceptance check from a clean checkout."""
from pathlib import Path
import argparse
import json
import os
import sys
from unittest.mock import MagicMock, patch

import pandas as pd
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sentinelai.investigation import csv_text
from sentinelai.validation import read_batch, validate
from sentinelai.demo import estimate_workload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-model", action="store_true", help="Allow the verified local artifact.")
    args = parser.parse_args()

    columns = json.loads((ROOT / "data/feature_contract.json").read_text())["source_input_columns"]
    example = pd.DataFrame(json.loads((ROOT / "data/synthetic_examples.json").read_text()))
    assert validate(example, columns).shape == (1, 32)
    invalid_examples = (
        example.drop(columns=["PROTOCOL"]),
        example.assign(L4_DST_PORT=65536),
        example.assign(IN_BYTES="invalid"),
        example.assign(PROTOCOL=6.5),
    )
    for frame in invalid_examples:
        try:
            validate(frame, columns)
        except ValueError:
            continue
        raise AssertionError("Invalid flow input passed schema validation.")
    accepted = example.assign(PROTOCOL=253, MIN_TTL=None)
    rejected = example.assign(L4_DST_PORT=65536)
    incoming = pd.concat([accepted, rejected], ignore_index=True).to_csv(index=False).encode()
    rows, errors = read_batch(incoming, columns)
    assert rows.index.tolist() == [1] and rows.iloc[0]["PROTOCOL"] == 253
    assert errors["Row"].tolist() == [2] and "L4_DST_PORT" in errors.iloc[0]["Issue"]
    assert csv_text("  =1+2\n") == "'=1+2"
    assert estimate_workload(1000, 0, .9, .01) == {"detected": 0, "false_alerts": 10, "missed": 0, "review_load": 10}
    assert estimate_workload(1000, 1, .9, .01)["review_load"] == 900
    for content in (b"", example.iloc[:0].to_csv(index=False).encode(), b"\xff"):
        try:
            read_batch(content, columns)
        except ValueError:
            continue
        raise AssertionError("Invalid CSV passed.")

    app = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=60).run()
    assert not app.exception
    assert any(metric.label == "Flows flagged for review" for metric in app.metric)
    assert any("UX.2.2" in item.value for item in app.caption)
    next(button for button in app.button if button.label == "Open guided investigation").click().run()
    assert not app.exception and app.radio(key="workspace").value == "Guided demo"
    assert any("Passed validation" in item.value for item in app.success)
    assert any(metric.label == "Below review threshold" for metric in app.metric)
    assert any("below the review threshold" in item.value for item in app.caption)
    assert any("TCP (6)" in item.value for item in app.markdown)
    assert any("Dashed line marks review threshold" in item.value for item in app.caption)
    selector = next(widget for widget in app.selectbox if widget.label == "Case to investigate")
    selector.select("One-way UDP flow").run()
    assert any(metric.label == "Flagged for review" for metric in app.metric)
    assert any("above the review threshold" in item.value for item in app.caption)
    assert any("UDP (17)" in item.value for item in app.markdown)
    assert any("Download guided evidence report" in widget.label for widget in app.get("download_button"))
    if args.with_model and os.getenv("SENTINELAI_PRIVATE_CASES"):
        for choice, label in [("Correct alert · labeled attack", "Attack"), ("Correct pass · labeled benign", "Benign"),
                              ("False alert · labeled benign", "Benign"), ("Missed attack · labeled attack", "Attack")]:
            app.selectbox[0].select(choice).run()
            assert not app.exception and not app.error
            assert any(f"**Benchmark label** · {label}" == item.value for item in app.markdown)
    else:
        assert not any("labeled" in choice for choice in selector.options)
    app.radio(key="workspace").set_value("Model assurance").run()
    assert not app.exception
    assert any(metric.label == "Average precision" for metric in app.metric)
    if args.with_model:
        from sentinelai.inference import load_hosted_model, load_verified, score_batch

        artifact = Path(os.environ.get("SENTINELAI_MODEL_PATH", ROOT / "artifacts/winner.joblib"))
        manifest = json.loads((ROOT / "data/model_manifest.json").read_text())
        model = load_verified(artifact, manifest["sha256"], columns)
        assert score_batch(model, rows)["attack_score"].between(0, 1).all()
        response = MagicMock()
        response.__enter__.return_value = response
        response.status_code = 200
        response.raw.read.return_value = artifact.read_bytes()
        with patch("sentinelai.inference.requests.get", return_value=response) as fetch:
            hosted = load_hosted_model("https://private.example/model", manifest["sha256"], columns)
            assert score_batch(hosted, rows)["attack_score"].equals(score_batch(model, rows)["attack_score"])
            assert fetch.call_args.kwargs["allow_redirects"] is False
            response.raw.read.assert_called_once_with(manifest["artifact_bytes"] + 1)
            for payload, status in [(b"wrong artifact", 200), (b"", 302)]:
                response.raw.read.return_value = payload
                response.status_code = status
                try:
                    load_hosted_model("https://private.example/model", manifest["sha256"], columns)
                except ValueError:
                    continue
                raise AssertionError("Unverified model response passed provisioning.")
        app.radio(key="workspace").set_value("Flow analyzer").run()
        next(button for button in app.button if button.label == "Score flow").click().run()
        assert not app.exception and not app.error
        assert any("Last scored values" == item.value for item in app.caption)
        app.radio(key="workspace").set_value("Batch analysis").run()
        app.checkbox(key="sample_mode").set_value(True).run()
        next(button for button in app.button if button.label == "Score flows").click().run()
        assert not app.exception and not app.error
        scored = next(table.value for table in app.dataframe if "attack_score" in table.value.columns)
        assert {metric.label: metric.value for metric in app.metric} == {
            "Accepted": "1", "Rejected": "0", "Flagged": "0", "Below threshold": "1"}
        assert scored["attack_score"].between(0, 1).all()
        assert scored["triage_label"].isin(["Flagged for review", "Benign prediction"]).all()
        demo = json.loads((ROOT / "data/reference_demo.json").read_text())
        assert abs(scored.iloc[0]["attack_score"] - demo["score"]) < 1e-8
        app.radio(key="workspace").set_value("Review queue").run()
        app.toggle[0].set_value(False).run()
        assert not app.exception and not app.error
        assert any(scored.iloc[0]["flow_id"] in item.value for item in app.text)
        disposition = next(widget for widget in app.selectbox if widget.label == "Analyst disposition")
        disposition.select("Needs investigation")
        app.text_area[0].set_value("Check source flow records")
        next(button for button in app.button if button.label == "Save review").click().run()
        assert any("Human review: Needs investigation" in item.value for item in app.text)
        fresh = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=60).run()
        fresh.radio(key="workspace").set_value("Review queue").run()
        assert not fresh.exception
        assert any("Score a flow or CSV" in item.value for item in fresh.caption)
        assert not any("Check source flow records" in item.value for item in fresh.text)
        app.radio(key="workspace").set_value("Batch analysis").run()
        next(button for button in app.button if button.label == "Clear batch and reviews").click().run()
        app.radio(key="workspace").set_value("Review queue").run()
        assert not any("Check source flow records" in item.value for item in app.text)
        print("Passed: reference model scored the synthetic flow in Streamlit.")
    else:
        app.radio(key="workspace").set_value("Flow analyzer").run()
        assert len(app.info) == 1 and "saved result" in app.info[0].value
        print("Passed: the preview shows a scored example and explanation without a model artifact.")
    print("Passed: input contract, partial rejection, missing value, unknown code, malformed CSV and export notes.")


if __name__ == "__main__":
    main()
