from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from engine import DEFAULT_RULE, correlate, corpus, normalize, validate_rule


def sequence(failures=5, **overrides):
    start = datetime(2026, 12, 4, tzinfo=timezone.utc)
    kinds = ['auth_failure'] * failures + ['auth_success', 'privileged_action']
    return [normalize({'timestamp': (start + timedelta(minutes=n)).isoformat(),
                       'user': 'maya', 'client': '192.0.2.1', 'kind': kind, **overrides})
            for n, kind in enumerate(kinds)]


def test_scenario_labels_and_unordered_input():
    for case in corpus():
        assert bool(correlate(list(reversed(case['events'])), DEFAULT_RULE)) == case['malicious'], case['name']


def test_threshold_window_disabled_and_boundary():
    assert len(correlate(sequence(), DEFAULT_RULE)) == 1
    assert not correlate(sequence(4), DEFAULT_RULE)
    assert not correlate(sequence(), {**DEFAULT_RULE, 'enabled': False})
    assert not correlate(sequence(), {**DEFAULT_RULE, 'window_minutes': 4})
    assert len(correlate(sequence(), {**DEFAULT_RULE, 'window_minutes': 6})) == 1


@pytest.mark.parametrize('field', ['user', 'client'])
def test_identity_must_match(field):
    events = sequence()
    events[-1] = normalize({**events[-1], field: 'different'})
    assert not correlate(events, DEFAULT_RULE)


def test_ordering_ties_and_reused_evidence():
    events = sequence()
    events[-1] = normalize({**events[-1], 'timestamp': events[-2]['timestamp']})
    assert not correlate(events, DEFAULT_RULE)
    events = sequence()
    events.append(normalize({**events[-1], 'timestamp': '2026-12-04T00:07:00Z'}))
    assert len(correlate(events, DEFAULT_RULE)) == 1


@pytest.mark.parametrize('change', [{'failure_threshold': 0}, {'failure_threshold': True}, {'window_minutes': 1441}, {'enabled': 'yes'}])
def test_invalid_rule(change):
    with pytest.raises(ValueError):
        validate_rule({**DEFAULT_RULE, **change})


def test_incidents_rule_and_triage_persist(tmp_path):
    path = tmp_path / 'phase2.sqlite3'
    with TestClient(create_app(path)) as client:
        assert client.get('/').status_code == 200
        assert 'Incident workspace' in client.get('/').text
        assert client.get('/static/app.js').status_code == 200
        assert client.get('/api/incidents').json()['incidents'] == []
        assert client.post('/api/demo').json()['inserted'] > 0
        assert client.post('/api/demo').json()['inserted'] == 0
        incidents = client.get('/api/incidents').json()['incidents']
        assert len(incidents) == 2
        incident = incidents[0]
        assert incident['status'] == 'open'
        assert incident['events'] == sorted(incident['events'], key=lambda e: (e['timestamp'], e['id']))
        assert client.patch('/api/incidents/' + incident['id'], json={'status': 'benign', 'note': 'Approved test'}).status_code == 200
        assert client.patch('/api/incidents/missing', json={'status': 'open'}).status_code == 404
        assert client.patch('/api/incidents/' + incident['id'], json={'status': 'wrong'}).status_code == 422
        assert client.patch('/api/incidents/' + incident['id'], json={'status': 'open', 'note': 'x'*2001}).status_code == 422
        assert client.put('/api/rule', json={**DEFAULT_RULE, 'failure_threshold': 0}).status_code == 422
        assert client.put('/api/rule', json={**DEFAULT_RULE, 'failure_threshold': 8}).status_code == 200
        assert client.get('/api/incidents').json()['incidents'] == []
    with TestClient(create_app(path)) as client:
        assert client.get('/api/rule').json()['failure_threshold'] == 8
        client.put('/api/rule', json=DEFAULT_RULE)
        restored = next(i for i in client.get('/api/incidents').json()['incidents'] if i['id'] == incident['id'])
        assert restored['status'] == 'benign'
        assert restored['note'] == 'Approved test'
        client.put('/api/rule', json={**DEFAULT_RULE, 'enabled': False})
        assert client.get('/api/incidents').json()['incidents'] == []
