"""Validated log normalization, deterministic correlation, and labelled evaluation."""
from datetime import datetime, timezone, timedelta
import hashlib
import json

DEFAULT_RULE = {"id": "AUTH-001", "name": "Authentication failures followed by privileged access", "enabled": True, "failure_threshold": 5, "window_minutes": 15}
KINDS = {"auth_failure", "auth_success", "privileged_action", "api_access", "account_change"}


def normalize(raw):
    if not isinstance(raw, dict):
        raise ValueError("Each event must be a JSON object")
    event = {k: raw.get(k, raw.get(alias)) for k, alias in [("timestamp", "time"), ("user", "username"), ("client", "ip"), ("kind", "event_type")]}
    for key, value in event.items():
        if not isinstance(value, str) or not value.strip() or len(value) > 200:
            raise ValueError(f"{key} must be a nonempty string of at most 200 characters")
    try:
        dt = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError()
    except ValueError:
        raise ValueError("timestamp must be ISO 8601 with a timezone") from None
    event["timestamp"] = dt.astimezone(timezone.utc).isoformat(timespec="microseconds")
    if event["kind"] not in KINDS:
        raise ValueError("Unsupported kind: " + event["kind"])
    for key, default in [("source", "simulated-app"), ("action", event["kind"])]:
        value = raw.get(key, default)
        if not isinstance(value, str) or len(value) > 500:
            raise ValueError(f"{key} must be a string of at most 500 characters")
        event[key] = value
    event["id"] = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()[:24]
    return event


def validate_rule(rule):
    if not isinstance(rule, dict) or type(rule.get("enabled")) is not bool:
        raise ValueError("enabled must be a boolean")
    for key, upper in [("failure_threshold", 100), ("window_minutes", 1440)]:
        if type(rule.get(key)) is not int or not 1 <= rule[key] <= upper:
            raise ValueError(f"{key} must be an integer from 1 to {upper}")
    return {**DEFAULT_RULE, **{k: rule[k] for k in ("enabled", "failure_threshold", "window_minutes")}}


def correlate(events, rule):
    if not rule["enabled"]:
        return []
    groups, incidents = {}, []
    for event in sorted(events, key=lambda e: (e["timestamp"], e["id"])):
        groups.setdefault((event["user"], event["client"]), []).append(event)
    for (user, client), history in groups.items():
        consumed = set()
        for action in history:
            if action["kind"] != "privileged_action":
                continue
            end = datetime.fromisoformat(action["timestamp"])
            start = end - timedelta(minutes=rule["window_minutes"])
            window = [e for e in history if start <= datetime.fromisoformat(e["timestamp"]) < end and e["id"] not in consumed]
            successes = [e for e in window if e["kind"] == "auth_success"]
            match = None
            for success in successes:
                failures = [e for e in window if e["kind"] == "auth_failure" and e["timestamp"] < success["timestamp"]]
                if len(failures) >= rule["failure_threshold"]:
                    match = failures + [success, action]
                    break
            if match:
                consumed.update(e["id"] for e in match)
                count = len(match) - 2
                score = min(100, 70 + count * 3)
                incidents.append({"id": hashlib.sha256((rule["id"] + action["id"]).encode()).hexdigest()[:16], "user": user, "client": client, "timestamp": action["timestamp"], "score": score, "severity": "critical" if score >= 90 else "high", "rule": dict(rule), "reason": f"{count} failed logins, a successful login, then {action['action']} within {rule['window_minutes']} minutes.", "events": sorted(match, key=lambda e: (e["timestamp"], e["id"]))})
    return sorted(incidents, key=lambda i: i["timestamp"], reverse=True)


def corpus():
    """Scenario labels are evaluation truth; never inputs to the detector."""
    cases = []
    specs = [("credential takeover", 7, True, True, 1, True), ("admin takeover", 5, True, True, 1, True), ("routine typo", 2, True, True, 1, False), ("failed attack only", 9, False, False, 1, False), ("ordinary API use", 0, True, False, 1, False), ("expired window", 6, True, True, 5, False), ("different client", 6, True, True, 1, False), ("no successful login", 6, False, True, 1, False), ("privilege before failures", 6, True, False, 1, False), ("routine administrator", 1, True, True, 1, False)]
    base = datetime(2026, 12, 4, 8, tzinfo=timezone.utc)
    for n, (name, failures, success, privileged, spacing, label) in enumerate(specs):
        events = []
        user = ["maya.chen", "alex.rivera", "sam.patel", "svc.build", "jordan.lee"][n % 5]
        client = f"192.0.2.{n + 10}"
        def add(kind, minute, other=False):
            events.append(normalize({"timestamp": (base + timedelta(hours=n, minutes=minute)).isoformat(), "user": user, "client": "198.51.100.42" if other else client, "kind": kind, "source": "identity-provider" if kind.startswith("auth") else "payments-api", "action": "Export privileged credentials" if kind == "privileged_action" else kind.replace("_", " ")}))
        if name == "privilege before failures":
            add("privileged_action", -1)
        for j in range(failures):
            add("auth_failure", j * spacing)
        if success:
            add("auth_success", failures * spacing, name == "different client")
        add("privileged_action" if privileged else "api_access", failures * spacing + 1, name == "different client")
        cases.append({"name": name, "malicious": label, "events": events})
    return cases


def evaluate(rule):
    rows = [{"name": case["name"], "expected": case["malicious"], "detected": bool(correlate(case["events"], rule))} for case in corpus()]
    tp = sum(r["expected"] and r["detected"] for r in rows)
    fp = sum(not r["expected"] and r["detected"] for r in rows)
    positives = sum(r["expected"] for r in rows)
    negatives = len(rows) - positives
    return {"recall": tp / positives, "false_positive_rate": fp / negatives, "precision": tp / (tp + fp) if tp + fp else None, "true_positives": tp, "false_positives": fp, "false_negatives": positives - tp, "true_negatives": negatives - fp, "cases": rows, "note": "Synthetic scenario-level holdout checks, not a production accuracy estimate."}
