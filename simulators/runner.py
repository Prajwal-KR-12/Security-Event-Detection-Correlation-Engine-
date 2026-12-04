"""Run actual local HTTP requests, recording service outcomes without credentials."""
import argparse
import asyncio
from datetime import datetime, timezone
import json
from typing import Literal
from uuid import uuid4

import httpx
from pydantic import BaseModel

from simulators.services import TRAINING_PASSWORD

SCENARIOS = {
    "routine": {"name": "Routine activity", "failures": 2, "login": True, "operation": "read_invoices",
                "description": "Two password mistakes, successful login, and ordinary API access."},
    "attack": {"name": "Suspicious takeover", "failures": 6, "login": True, "operation": "grant_admin",
               "description": "Six failed guesses, successful login, and a privileged API action."},
    "failed_attack": {"name": "Unsuccessful guessing", "failures": 7, "login": False, "operation": None,
                      "description": "Seven failed guesses without a successful login or API access."},
}


class RunRequest(BaseModel):
    scenario: Literal["routine", "attack", "failed_attack"]


async def run_scenario(client, scenario):
    spec = SCENARIOS[scenario]
    run_id = uuid4().hex
    user, address = "sim." + run_id[:12], "192.0.2.70"
    result = {"id": run_id, "scenario": scenario, "name": spec["name"], "user": user, "client": address,
              "started_at": datetime.now(timezone.utc).isoformat(), "status": "running", "steps": [], "events": []}
    token = None

    async def request(path, body, expected_status, headers=None):
        response = await client.post(path, json=body, headers=headers or {})
        # Never include request bodies, passwords, session tokens, or arbitrary error bodies in the trace.
        step = {"number": len(result["steps"]) + 1, "service": "Authentication" if "/auth/" in path else "Business API",
                "request": "POST " + path, "http_status": response.status_code}
        result["steps"].append(step)
        if response.status_code != expected_status:
            raise ValueError(f"{step['service']} returned HTTP {response.status_code}; expected {expected_status}. Check the service and ingestion endpoint.")
        payload = response.json()
        event = payload["event"]
        step["event_id"] = event["id"]
        step["outcome"] = payload["result"]
        result["events"].append(event)
        return payload

    try:
        for _ in range(spec["failures"]):
            await request("/simulators/auth/login", {"user": user, "client": address, "password": "incorrect-training-password"}, 401)
        if spec["login"]:
            payload = await request("/simulators/auth/login", {"user": user, "client": address, "password": TRAINING_PASSWORD}, 200)
            token = payload["token"]
            await request("/simulators/api/access", {"client": address, "operation": spec["operation"]}, 200,
                          {"Authorization": "Bearer " + token})
        result["status"] = "completed"
    except (httpx.HTTPError, ValueError, KeyError):
        result["status"] = "failed"
        result["error"] = "A simulator request failed. The trace shows the last service response. Events already delivered remain stored; a retry starts a new run."
    finally:
        if token:
            try:
                await client.post("/simulators/auth/logout", headers={"Authorization": "Bearer " + token})
            except httpx.HTTPError:
                pass  # Simulator sessions expire after ten minutes if cleanup cannot reach the service.
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
    return result


async def cli_run(scenario):
    # Fixed local destination: this runner cannot be pointed at external systems.
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8000", timeout=30, trust_env=False) as client:
        response = await client.post("/api/simulations/run", json={"scenario": scenario})
        response.raise_for_status()
        report = response.json()
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "completed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    args = parser.parse_args()
    try:
        code = asyncio.run(cli_run(args.scenario))
    except httpx.HTTPError:
        parser.exit(1, "Cannot complete the simulation. Start the engine at http://127.0.0.1:8000 and check its logs.\n")
    raise SystemExit(code)


if __name__ == "__main__":
    main()
