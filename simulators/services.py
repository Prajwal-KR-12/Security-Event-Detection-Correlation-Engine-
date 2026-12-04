"""Two toy services. These credentials and sessions are strictly for simulated accounts."""
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, IPvAnyAddress

from engine import normalize

TRAINING_PASSWORD = "training-only-password"


class Login(BaseModel):
    user: str = Field(pattern=r"^sim\.[a-f0-9]{12}$", max_length=16)
    client: IPvAnyAddress
    password: str = Field(min_length=1, max_length=100)


class Access(BaseModel):
    client: IPvAnyAddress
    operation: Literal["read_invoices", "grant_admin"]


def create_services(deliver):
    """deliver sends a raw source log through the engine's ingestion endpoint."""
    auth = FastAPI(title="Simulated authentication service")
    access = FastAPI(title="Simulated business API")
    sessions = {}

    async def emit(user, client, kind, action, authentication=False):
        timestamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        if authentication:
            raw = {"time": timestamp, "username": user, "ip": client, "event_type": kind,
                   "source": "auth-simulator", "action": action}
        else:
            raw = {"timestamp": timestamp, "user": user, "client": client, "kind": kind,
                   "source": "api-simulator", "action": action}
        await deliver(raw)
        return normalize(raw)

    @auth.post("/login")
    async def login(body: Login):
        now = datetime.now(timezone.utc)
        for token in list(sessions):
            if sessions[token]["expires"] <= now:
                del sessions[token]
        succeeded = body.password == TRAINING_PASSWORD
        if succeeded and len(sessions) >= 1000:
            raise HTTPException(503, "Simulation session limit reached; retry after sessions expire")
        event = await emit(body.user, str(body.client), "auth_success" if succeeded else "auth_failure",
                           "Login succeeded" if succeeded else "Invalid password", authentication=True)
        if not succeeded:
            # An expected failed login is a service outcome, not an ingestion failure.
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=401, content={"result": "denied", "event": event})
        token = uuid4().hex
        sessions[token] = {"user": body.user, "client": str(body.client), "expires": now + timedelta(minutes=10)}
        return {"result": "authenticated", "token": token, "event": event}

    @access.post("/access")
    async def api_access(body: Access, authorization: str | None = Header(None)):
        token = authorization.removeprefix("Bearer ") if authorization and authorization.startswith("Bearer ") else ""
        session = sessions.get(token)
        if not session or session["expires"] <= datetime.now(timezone.utc) or session["client"] != str(body.client):
            raise HTTPException(401, "Valid simulator session for this client required")
        privileged = body.operation == "grant_admin"
        event = await emit(session["user"], str(body.client), "privileged_action" if privileged else "api_access",
                           "Grant simulated administrator role" if privileged else "GET simulated invoices")
        return {"result": "completed", "event": event}

    @auth.post("/logout")
    def logout(authorization: str | None = Header(None)):
        if authorization and authorization.startswith("Bearer "):
            sessions.pop(authorization.removeprefix("Bearer "), None)
        return {"result": "session closed"}

    return auth, access
