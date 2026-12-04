import json

from fastapi.testclient import TestClient
import pytest

from app.main import create_app
from app.store import EventStore
from engine import DEFAULT_RULE
from simulators.services import TRAINING_PASSWORD


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / 'simulation.sqlite3')) as test_client:
        yield test_client


@pytest.mark.parametrize('scenario,events,incidents', [('routine', 4, 0), ('attack', 8, 1), ('failed_attack', 7, 0)])
def test_full_service_pipeline(client, scenario, events, incidents):
    response = client.post('/api/simulations/run', json={'scenario': scenario})
    assert response.status_code == 200
    report = response.json()
    assert report['status'] == 'completed'
    assert report['stored_events'] == events
    assert len(report['events']) == events
    assert len(report['steps']) == events
    assert len(report['incidents']) == incidents
    assert report['rule'] == DEFAULT_RULE
    assert report['started_at'] <= report['finished_at']
    stored = client.get('/api/events', params={'user': report['user']}).json()
    assert stored['total'] == events
    assert {event['id'] for event in stored['events']} == {event['id'] for event in report['events']}
    assert all(step['event_id'] in {event['id'] for event in stored['events']} for step in report['steps'])
    assert report['steps'][0]['http_status'] == 401
    assert report['events'][0]['source'] == 'auth-simulator'
    if scenario != 'failed_attack':
        assert report['steps'][-1]['http_status'] == 200
        assert report['events'][-1]['source'] == 'api-simulator'
    serialized = json.dumps(report)
    assert TRAINING_PASSWORD not in serialized
    assert 'incorrect-training-password' not in serialized
    assert '"token"' not in serialized
    assert '"password"' not in serialized


def test_repeated_runs_are_isolated_and_respect_saved_rule(client):
    first = client.post('/api/simulations/run', json={'scenario': 'attack'}).json()
    second = client.post('/api/simulations/run', json={'scenario': 'attack'}).json()
    assert first['user'] != second['user']
    assert first['incidents'][0]['id'] != second['incidents'][0]['id']
    assert client.get('/api/events').json()['total'] == 16
    client.put('/api/rule', json={**DEFAULT_RULE, 'failure_threshold': 8})
    strict = client.post('/api/simulations/run', json={'scenario': 'attack'}).json()
    assert strict['stored_events'] == 8
    assert strict['incidents'] == []
    assert strict['rule']['failure_threshold'] == 8
    client.put('/api/rule', json={**DEFAULT_RULE, 'enabled': False})
    disabled = client.post('/api/simulations/run', json={'scenario': 'attack'}).json()
    assert disabled['incidents'] == []


def test_sessions_guard_privileged_actions_and_logout(client):
    body = {'client': '192.0.2.70', 'operation': 'grant_admin'}
    assert client.post('/simulators/api/access', json=body).status_code == 401
    login = client.post('/simulators/auth/login', json={'user': 'sim.abcdef123456', 'client': body['client'], 'password': TRAINING_PASSWORD})
    assert login.status_code == 200
    headers = {'Authorization': 'Bearer ' + login.json()['token']}
    assert client.post('/simulators/api/access', json={**body, 'client': '192.0.2.71'}, headers=headers).status_code == 401
    assert client.post('/simulators/api/access', json=body, headers=headers).status_code == 200
    client.post('/simulators/auth/logout', headers=headers)
    assert client.post('/simulators/api/access', json=body, headers=headers).status_code == 401
    events = client.get('/api/events').json()['events']
    assert len(events) == 2
    assert {event['kind'] for event in events} == {'auth_success', 'privileged_action'}


def test_invalid_inputs_do_not_generate_events(client):
    assert client.post('/api/simulations/run', json={'scenario': 'arbitrary-target'}).status_code == 422
    assert client.post('/api/simulations/run', json={}).status_code == 422
    for user, address in [('real-user', '192.0.2.70'), ('sim.abcdef123456', 'invalid-address')]:
        assert client.post('/simulators/auth/login', json={'user': user, 'client': address, 'password': TRAINING_PASSWORD}).status_code == 422
    assert client.get('/api/events').json()['total'] == 0
    assert len(client.get('/api/simulations').json()['scenarios']) == 3


def test_partial_delivery_reports_failure_and_preserves_delivered_events(client, monkeypatch):
    original = EventStore.ingest
    calls = 0

    def fail_third(self, events):
        nonlocal calls
        calls += 1
        if calls == 3:
            raise RuntimeError('Simulated storage outage')
        return original(self, events)

    monkeypatch.setattr(EventStore, 'ingest', fail_third)
    report = client.post('/api/simulations/run', json={'scenario': 'attack'}).json()
    assert report['status'] == 'failed'
    assert report['stored_events'] == 2
    assert len(report['events']) == 2
    assert report['steps'][-1]['http_status'] == 503
    assert client.get('/api/events').json()['total'] == 2
    assert report['incidents'] == []
    assert TRAINING_PASSWORD not in json.dumps(report)
