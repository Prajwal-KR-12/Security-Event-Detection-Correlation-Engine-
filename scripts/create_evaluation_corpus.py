"""Reproduce the authored synthetic fixtures. Labels are analyst assumptions, not rule output."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path


def build():
    cases = []

    def add(identifier, name, malicious, rationale, timeline):
        user = f"benchmark.{identifier}"
        base = datetime(2026, 11, 12, 10, tzinfo=timezone.utc)
        events = [{"timestamp": (base + timedelta(seconds=seconds)).isoformat(), "user": user,
                   "client": client, "kind": kind,
                   "source": "benchmark-identity" if kind.startswith("auth_") else "benchmark-admin",
                   "action": "Grant production administrator" if kind == "privileged_action" else kind.replace("_", " ")}
                  for seconds, kind, client in timeline]
        cases.append({"id": identifier, "name": name, "malicious": malicious, "rationale": rationale, "events": events})

    def chain(count, step=40, client="203.0.113.50"):
        return [(i * step, "auth_failure", client) for i in range(count)] + [(count * step, "auth_success", client), ((count + 1) * step, "privileged_action", client)]

    add("attack-fast", "Rapid credential takeover", True, "Simulated attacker guesses a password and grants administrative access.", chain(6, 23))
    add("attack-boundary", "Takeover at the 15-minute boundary", True, "Simulated compromise with the first failure exactly 15 minutes before the privileged action.", chain(5, 150))
    add("attack-burst", "Burst attack with unordered delivery", True, "Simulated takeover; logs arrive in reverse order but timestamps establish the sequence.", list(reversed(chain(8, 11))))
    add("attack-slow", "Low-and-slow password attack", True, "Known simulated attack takes longer than the default window, so the default rule misses it.", chain(6, 240))
    rotated = chain(6, 25)
    rotated[-2:] = [(time, kind, "203.0.113.90") for time, kind, _ in rotated[-2:]]
    add("attack-rotated", "Attacker changes client address", True, "The simulated attacker changes address before successful login; same-client matching loses the connection.", rotated)
    add("attack-few", "Compromise after three guesses", True, "Known simulated compromise succeeds below the default failure threshold.", chain(3, 37))
    add("benign-typos", "Two ordinary password mistakes", False, "The legitimate administrator corrects two typing mistakes and performs an approved action.", chain(2, 35))
    add("benign-admin", "Routine administrator session", False, "The legitimate administrator signs in without failures and performs approved work.", chain(0, 45))
    add("benign-no-success", "Stale client password retries", False, "An old client retries a stale password; there is no successful login or privileged access.", [(i * 15, "auth_failure", "203.0.113.50") for i in range(9)])
    ordinary = chain(6, 30)
    ordinary[-1] = (ordinary[-1][0], "api_access", ordinary[-1][2])
    add("benign-api", "Password recovery then ordinary API use", False, "The legitimate user recovers access and reads ordinary data; there is no privileged action.", ordinary)
    earlier = chain(5, 30)
    earlier[-2] = (-30, "auth_success", "203.0.113.50")
    add("benign-order", "Unrelated login precedes failures", False, "The legitimate session predates background failures; no success follows those failures.", earlier)
    add("benign-drill", "Approved authentication test", False, "An authorized test intentionally produces six failures, then a login and privileged action. The rule cannot infer approval from these fields.", chain(6, 33))
    return {"version": "synthetic-benchmark-v1", "scenarios": cases}


if __name__ == "__main__":
    destination = Path(__file__).resolve().parents[1] / "evaluation" / "corpus.json"
    destination.parent.mkdir(exist_ok=True)
    destination.write_text(json.dumps(build(), indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {destination}")
