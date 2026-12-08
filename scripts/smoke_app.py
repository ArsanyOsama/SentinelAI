"""Run the starter's acceptance check from a clean checkout."""
from pathlib import Path
import argparse
import json
import sys

import pandas as pd
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sentinelai.validation import validate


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

    app = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=60).run()
    assert not app.exception
    assert len(app.tabs) == 3 and len(app.metric) >= 8
    assert any(metric.label == "Average precision" for metric in app.metric)
    if args.with_model:
        app.checkbox(key="sample_mode").set_value(True).run()
        next(button for button in app.button if button.label == "Score flows").click().run()
        assert not app.exception and not app.error
        scored = next(table.value for table in app.dataframe if "attack_score" in table.value.columns)
        assert scored["attack_score"].between(0, 1).all()
        assert scored["triage_label"].isin(["Flagged for review", "Benign prediction"]).all()
        demo = json.loads((ROOT / "data/reference_demo.json").read_text())
        assert abs(scored.iloc[0]["attack_score"] - demo["score"]) < 1e-8
        print("Passed: reference model scored the synthetic flow in Streamlit.")
    else:
        assert len(app.info) == 1 and "saved result" in app.info[0].value
        print("Passed: the preview shows a scored example and explanation without a model artifact.")
    print("Passed: input contract and four invalid-input checks.")


if __name__ == "__main__":
    main()
