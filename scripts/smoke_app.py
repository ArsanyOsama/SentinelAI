"""Run the starter's acceptance check from a clean checkout."""
from pathlib import Path
import argparse
import json
import sys

import pandas as pd
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sentinelai.investigation import csv_text
from sentinelai.validation import read_batch, validate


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
    for content in (b"", example.iloc[:0].to_csv(index=False).encode(), b"\xff"):
        try:
            read_batch(content, columns)
        except ValueError:
            continue
        raise AssertionError("Invalid CSV passed.")

    app = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=60).run()
    assert not app.exception
    assert len(app.tabs) == 6
    assert any(metric.label == "Average precision" for metric in app.metric)
    if args.with_model:
        from sentinelai.inference import load_verified, score_batch

        read_json = lambda name: json.loads((ROOT / name).read_text())
        import os
        artifact = Path(os.environ.get("SENTINELAI_MODEL_PATH", ROOT / "artifacts/winner.joblib"))
        manifest = read_json("data/model_manifest.json")
        model = load_verified(artifact, manifest["sha256"], columns)
        assert score_batch(model, rows)["attack_score"].between(0, 1).all()
        next(button for button in app.button if button.label == "Score flow").click().run()
        assert not app.exception and not app.error
        assert any("Last scored values" == item.value for item in app.caption)
        app.checkbox(key="sample_mode").set_value(True).run()
        next(button for button in app.button if button.label == "Score flows").click().run()
        assert not app.exception and not app.error
        scored = next(table.value for table in app.dataframe if "attack_score" in table.value.columns)
        assert scored["attack_score"].between(0, 1).all()
        assert scored["triage_label"].isin(["Flagged for review", "Benign prediction"]).all()
        demo = json.loads((ROOT / "data/reference_demo.json").read_text())
        assert abs(scored.iloc[0]["attack_score"] - demo["score"]) < 1e-8
        app.toggle[0].set_value(False).run()
        assert not app.exception and not app.error
        assert any(scored.iloc[0]["flow_id"] in item.value for item in app.text)
        disposition = next(widget for widget in app.selectbox if widget.label == "Analyst disposition")
        disposition.select("Needs investigation")
        app.text_area[0].set_value("Check source flow records")
        next(button for button in app.button if button.label == "Save review").click().run()
        assert any("Human review: Needs investigation" in item.value for item in app.text)
        fresh = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=60).run()
        assert not fresh.exception
        assert not any("Check source flow records" in item.value for item in fresh.text)
        next(button for button in app.button if button.label == "Clear batch and reviews").click().run()
        assert not any("Check source flow records" in item.value for item in app.text)
        print("Passed: reference model scored the synthetic flow in Streamlit.")
    else:
        assert len(app.info) == 1 and "saved result" in app.info[0].value
        print("Passed: the preview shows a scored example and explanation without a model artifact.")
    print("Passed: input contract, partial rejection, missing value, unknown code, malformed CSV and export notes.")


if __name__ == "__main__":
    main()
