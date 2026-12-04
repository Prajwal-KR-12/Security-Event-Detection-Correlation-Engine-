"""Local, single-analyst API. Start with: python -m uvicorn app.main:app --reload."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import httpx

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.store import EventStore
from engine import KINDS, normalize, correlate, validate_rule, corpus
from evaluation import evaluate
from simulators.services import create_services
from simulators.runner import RunRequest, SCENARIOS, run_scenario

MAX_BODY_BYTES = 2_000_000
MAX_BATCH = 1000


class Decision(BaseModel):
    status: str
    note: str = Field(default="", max_length=2000)


def utc_time(value):
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError()
        return timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, TypeError):
        raise ValueError("Use an ISO 8601 timestamp with a timezone") from None


def create_app(db_path=None):
    api = FastAPI(title="Security Event Detection & Correlation Engine", version="0.4.0",
                  description="Local analyst workspace: logs, configurable detection, and incident review. Use only simulated logs.")
    store = EventStore(db_path or os.environ.get("SECURITY_DB_PATH", "data/security.sqlite3"))
    static = Path(__file__).parent / "static"
    api.mount("/static", StaticFiles(directory=static), name="static")

    async def deliver(raw):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api, raise_app_exceptions=False), base_url="http://local") as client:
            response = await client.post("/api/events", json=[raw])
        if response.status_code != 201:
            raise HTTPException(503, "The ingestion endpoint rejected the simulator event")

    auth_service, api_service = create_services(deliver)
    api.mount("/simulators/auth", auth_service)
    api.mount("/simulators/api", api_service)

    @api.get("/api/simulations")
    def simulation_catalog():
        return {"scenarios": [{"id": key, "name": spec["name"], "description": spec["description"]} for key, spec in SCENARIOS.items()]}

    @api.post("/api/simulations/run")
    async def simulate(body: RunRequest):
        rule_snapshot = store.get_rule()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api, raise_app_exceptions=False), base_url="http://local") as client:
            report = await run_scenario(client, body.scenario)
        report["rule"] = rule_snapshot
        events = store.search(user=report["user"], limit=100)["events"]
        report["stored_events"] = len(events)
        report["incidents"] = correlate(events, rule_snapshot)
        return report

    @api.get("/", include_in_schema=False)
    def home():
        return FileResponse(static / "index.html")

    def current_incidents():
        decisions = store.decisions()
        return [{**incident, **decisions.get(incident["id"], {"status": "open", "note": ""})}
                for incident in correlate(store.all_events(), store.get_rule())]

    @api.get("/api/incidents")
    def incidents():
        return {"incidents": current_incidents(), "rule": store.get_rule(), "event_count": store.search(limit=1)["total"]}

    @api.get("/api/rule")
    def rule():
        return store.get_rule()

    @api.get("/api/evaluation")
    def evaluation():
        """Evaluate the saved rule on the fixed benchmark without modifying live logs."""
        return evaluate(store.get_rule())

    @api.put("/api/rule")
    def update_rule(body: dict):
        try:
            updated = validate_rule(body)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        store.save_rule(updated)
        return updated

    @api.patch("/api/incidents/{incident_id}")
    def triage(incident_id: str, body: Decision):
        if body.status not in {"open", "confirmed", "benign"}:
            raise HTTPException(422, "Status must be open, confirmed, or benign")
        if not any(i["id"] == incident_id for i in current_incidents()):
            raise HTTPException(404, "Incident does not match the current rule")
        store.save_decision(incident_id, body.status, body.note)
        return {"id": incident_id, "status": body.status, "note": body.note}

    @api.post("/api/demo", status_code=201)
    def load_demo():
        """Explicit, repeatable demo load. Does not delete existing events."""
        return store.ingest([event for case in corpus()[:3] for event in case["events"]])

    @api.get("/health")
    def health():
        return {"status": "ok"}

    @api.post("/api/events", status_code=201)
    async def ingest(request: Request):
        """Submit a JSON array of 1–1000 events. Invalid batches write nothing."""
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "Send application/json")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_BODY_BYTES:
                raise HTTPException(413, "Batch exceeds 2 MB; split it into smaller batches")
        try:
            raw = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(400, "Invalid JSON") from None
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_BATCH:
            raise HTTPException(422, "Send a JSON array of 1–1000 events")
        normalized = []
        for index, event in enumerate(raw):
            try:
                normalized.append(normalize(event))
            except ValueError as error:
                raise HTTPException(422, {"event_index": index, "error": str(error)}) from None
        return store.ingest(normalized)

    @api.get("/api/events")
    def search(user: str | None = Query(None, max_length=200),
               client: str | None = Query(None, max_length=200),
               kind: str | None = None, start: str | None = None, end: str | None = None,
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        """Exact identity/type filters, inclusive time bounds, newest first."""
        if kind is not None and kind not in KINDS:
            raise HTTPException(422, "Unsupported event kind")
        try:
            start = utc_time(start) if start is not None else None
            end = utc_time(end) if end is not None else None
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        if start and end and start > end:
            raise HTTPException(422, "start must be earlier than or equal to end")
        return store.search(user=user, client=client, kind=kind, start=start, end=end, limit=limit, offset=offset)

    return api


app = create_app()
