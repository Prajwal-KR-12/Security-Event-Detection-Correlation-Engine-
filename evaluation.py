"""Scenario-level evaluation on a fixed, labelled synthetic corpus."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from engine import DEFAULT_RULE, correlate, normalize, validate_rule

CORPUS_PATH = Path(__file__).parent / "evaluation" / "corpus.json"


def evaluate(rule, path=CORPUS_PATH):
    rule = validate_rule(rule)
    raw = Path(path).read_bytes()
    corpus = json.loads(raw)
    if not isinstance(corpus, dict) or not isinstance(corpus.get("version"), str):
        raise ValueError("Corpus must have a string version")
    scenarios = corpus.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Corpus must have a nonempty scenarios array")
    rows, seen = [], set()
    for case in scenarios:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not case["id"] or case["id"] in seen:
            raise ValueError("Scenario IDs must be unique nonempty strings")
        seen.add(case["id"])
        if type(case.get("malicious")) is not bool:
            raise ValueError("Scenario malicious labels must be booleans")
        for key in ("name", "rationale"):
            if not isinstance(case.get(key), str) or not case[key].strip():
                raise ValueError(f"Scenario {key} must be a nonempty string")
        if not isinstance(case.get("events"), list) or not case["events"]:
            raise ValueError("Each scenario must have a nonempty events array")
        # Ground truth and rationale are never passed to the detection engine.
        events = list({e["id"]: e for e in map(normalize, case["events"])}.values())
        matches = correlate(events, rule)
        detected = bool(matches)
        outcome = ("true_positive" if detected else "false_negative") if case["malicious"] else ("false_positive" if detected else "true_negative")
        rows.append({"id": case["id"], "name": case["name"], "malicious": case["malicious"],
                     "rationale": case["rationale"], "detected": detected, "outcome": outcome,
                     "incident_count": len(matches), "events": sorted(events, key=lambda e: (e["timestamp"], e["id"]))})
    counts = {key: sum(r["outcome"] == key for r in rows)
              for key in ("true_positive", "false_positive", "true_negative", "false_negative")}
    tp, fp, tn, fn = (counts[k] for k in ("true_positive", "false_positive", "true_negative", "false_negative"))

    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    return {"corpus_version": corpus["version"], "corpus_sha256": hashlib.sha256(raw).hexdigest(),
            "evaluated_at": datetime.now(timezone.utc).isoformat(), "rule": rule,
            "scenario_count": len(rows), "event_count": sum(len(row["events"]) for row in rows),
            "counts": counts, "metrics": {"recall": ratio(tp, tp + fn), "precision": ratio(tp, tp + fp),
            "false_positive_rate": ratio(fp, fp + tn)}, "scenarios": rows,
            "unit": "scenario", "note": "Fixed synthetic benchmark, separate from demo and live logs. Authored after the initial rule; not a blind holdout or production accuracy estimate. Repeated tuning on this corpus makes it a development benchmark."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=CORPUS_PATH)
    parser.add_argument("--threshold", type=int, default=DEFAULT_RULE["failure_threshold"])
    parser.add_argument("--window", type=int, default=DEFAULT_RULE["window_minutes"])
    parser.add_argument("--disabled", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        report = evaluate({**DEFAULT_RULE, "failure_threshold": args.threshold, "window_minutes": args.window, "enabled": not args.disabled}, args.corpus)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    output = json.dumps(report, indent=2, allow_nan=False)
    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
        print(f"Report saved to {args.output}")
    else:
        print(output)


if __name__ == "__main__":
    main()
