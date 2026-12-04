import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "events.sqlite3")) as test_client:
        yield test_client


def event(**overrides):
    return {"timestamp": "2026-12-04T10:00:00Z", "user": "maya", "client": "192.0.2.10",
            "kind": "auth_failure", "source": "auth-simulator", **overrides}


def test_normalization_duplicates_and_persistence(tmp_path):
    path = tmp_path / "persistent.sqlite3"
    with TestClient(create_app(path)) as client:
        response = client.post("/api/events", json=[event(), event(timestamp="2026-12-04T15:30:00+05:30")])
        assert response.status_code == 201
        assert response.json() == {"received": 2, "inserted": 1, "duplicates": 1}
    with TestClient(create_app(path)) as client:
        row = client.get("/api/events").json()["events"][0]
        assert row["timestamp"] == "2026-12-04T10:00:00.000000+00:00"
        assert row["user"] == "maya"


@pytest.mark.parametrize("invalid", [event(timestamp="yesterday"), event(timestamp="2026-12-04T10:00:00"),
    event(user=""), event(kind="unknown"), event(action=123), "not an object"])
def test_invalid_batch_is_atomic(client, invalid):
    response = client.post("/api/events", json=[event(), invalid])
    assert response.status_code == 422
    assert response.json()["detail"]["event_index"] == 1
    assert client.get("/api/events").json()["total"] == 0


def test_search_filters_pagination_and_fractional_order(client):
    client.post("/api/events", json=[event(), event(user="alex", kind="auth_success"),
        event(timestamp="2026-12-04T10:00:00.100000Z")])
    result = client.get("/api/events", params={"user": "maya", "client": "192.0.2.10", "kind": "auth_failure",
                                              "start": "2026-12-04T10:00:00Z", "limit": 1}).json()
    assert result["total"] == 2
    assert result["events"][0]["timestamp"].endswith("00.100000+00:00")
    assert len(client.get("/api/events", params={"offset": 2}).json()["events"]) == 1
    assert client.get("/api/events", params={"end": "2026-12-04T10:00:00Z"}).json()["total"] == 2


def test_aliases_and_parameterized_queries(client):
    response = client.post("/api/events", json=[{"time": "2026-12-04T10:00:00Z", "username": "o'reilly",
                                               "ip": "192.0.2.1", "event_type": "api_access"}])
    assert response.status_code == 201
    assert client.get("/api/events", params={"user": "o'reilly"}).json()["total"] == 1
    assert client.get("/api/events", params={"user": "' OR 1=1 --"}).json()["total"] == 0


@pytest.mark.parametrize("params", [{"start": "nope"}, {"start": "2026-12-05T00:00:00Z", "end": "2026-12-04T00:00:00Z"},
                                     {"limit": 0}, {"offset": -1}, {"kind": "bad"}])
def test_invalid_search(client, params):
    assert client.get("/api/events", params=params).status_code == 422


def test_request_limits(client):
    assert client.post("/api/events", content="[]").status_code == 415
    assert client.post("/api/events", content="{", headers={"Content-Type": "application/json"}).status_code == 400
    assert client.post("/api/events", json=[]).status_code == 422
    assert client.post("/api/events", json=[event()] * 1001).status_code == 422
    assert client.post("/api/events", content=" " * 2_000_001,
                       headers={"Content-Type": "application/json"}).status_code == 413
