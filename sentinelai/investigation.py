"""Build a traceable, deterministic analyst report from an already scored flow."""
import re


def clean_notes(notes):
    return re.sub(r"[\x00-\x1f\x7f]", " ", notes).strip()[:500]


def csv_text(notes):
    value = clean_notes(notes)
    return "'" + value if value.startswith(("=", "+", "-", "@")) else value


def report_text(prediction, row, evidence, disposition, notes):
    flow_id = prediction["flow_id"]
    score = prediction["attack_score"]
    threshold = prediction["decision_threshold"]
    if abs(score - evidence["score"]) > 1e-8:
        raise ValueError("The explanation score differs from the selected flow's score.")
    fields = {"PROTOCOL": "IP protocol", "L4_SRC_PORT": "Source port", "L4_DST_PORT": "Destination port",
              "IN_BYTES": "Incoming bytes", "OUT_BYTES": "Outgoing bytes", "IN_PKTS": "Incoming packets",
              "OUT_PKTS": "Outgoing packets", "MIN_TTL": "Minimum TTL"}
    measurements = [f"- {name}: {row[key]:g}" if row[key] == row[key] else f"- {name}: missing"
                    for key, name in fields.items()]
    effects = [f"- {change['feature']}: {100 * change['effect']:+.2f} percentage points"
               for change in evidence["contributions"]]
    return "\n".join([
        "SentinelAI investigation report", f"Case and flow: {flow_id}", f"Batch: {prediction['batch_id']}",
        f"Model: {prediction['model_version']} | Input: {prediction['contract_version']}",
        f"[SCORE:{flow_id}] Attack score {score:.6f} | Threshold {threshold:.6f}",
        f"Model triage: {prediction['triage_label']}", "",
        f"[FLOW:{flow_id}] Observed flow measurements", *measurements, "",
        f"[PATH:{flow_id}] Largest changes in score along the fitted forest paths", *effects,
        f"Baseline {evidence['baseline']:.6f}; other feature effects {evidence['remaining_effect']:+.6f}.", "",
        "Interpretation: the fitted forest placed the flow " + ("at or above" if score >= threshold else "below")
        + " the reference review threshold.",
        "Evidence limits: this is a binary traffic classification score. Packet contents, endpoint activity, "
        "capture context and ground truth are unavailable in this flow record.",
        "Verification: check the exporter and field units, compare with authorized flow logs and expected "
        "service traffic, then use endpoint or asset records to corroborate any suspicious behavior.", "",
        f"Human review: {disposition}", f"Analyst notes: {clean_notes(notes) or 'None'}", "",
    ])
