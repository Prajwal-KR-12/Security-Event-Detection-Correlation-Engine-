import json
from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest

from app.main import create_app
from engine import DEFAULT_RULE, corpus as demo_corpus
from evaluation import CORPUS_PATH, evaluate
from scripts.create_evaluation_corpus import build


def test_benchmark_expected_counts_and_metrics():
    report = evaluate(DEFAULT_RULE)
    assert report['scenario_count'] == 12
    assert report['counts'] == {'true_positive': 3, 'false_positive': 1, 'true_negative': 5, 'false_negative': 3}
    assert report['metrics'] == {'recall': .5, 'precision': .75, 'false_positive_rate': 1/6}
    assert report['unit'] == 'scenario'
    assert len(report['corpus_sha256']) == 64
    cases = {row['id']: row for row in report['scenarios']}
    assert cases['attack-rotated']['outcome'] == 'false_negative'
    assert cases['benign-drill']['outcome'] == 'false_positive'
    assert cases['attack-boundary']['outcome'] == 'true_positive'
    assert report['rule'] == DEFAULT_RULE


def test_fixture_is_reproducible_and_separate_from_demo():
    assert json.loads(CORPUS_PATH.read_text()) == build()
    demo_ids = {event['id'] for case in demo_corpus() for event in case['events']}
    report = evaluate(DEFAULT_RULE)
    assert not demo_ids.intersection(event['id'] for case in report['scenarios'] for event in case['events'])


def test_high_threshold_and_disabled_rule():
    high = evaluate({**DEFAULT_RULE, 'failure_threshold': 8})
    assert high['counts'] == {'true_positive': 1, 'false_positive': 0, 'true_negative': 6, 'false_negative': 5}
    disabled = evaluate({**DEFAULT_RULE, 'enabled': False})
    assert disabled['metrics'] == {'recall': 0, 'precision': None, 'false_positive_rate': 0}
    assert disabled['counts']['false_negative'] == 6
    assert disabled['counts']['true_negative'] == 6
    json.dumps(disabled, allow_nan=False)


def test_missing_positive_class_has_undefined_recall(tmp_path):
    data = build()
    data['scenarios'] = [case for case in data['scenarios'] if not case['malicious']]
    path = tmp_path / 'benign-only.json'
    path.write_text(json.dumps(data))
    report = evaluate(DEFAULT_RULE, path)
    assert report['metrics']['recall'] is None
    assert report['metrics']['precision'] == 0
    assert report['metrics']['false_positive_rate'] == 1/6


@pytest.mark.parametrize('change', ['label', 'duplicate', 'events', 'name'])
def test_invalid_corpus_is_rejected(tmp_path, change):
    data = build()
    if change == 'label':
        data['scenarios'][0]['malicious'] = 'true'
    elif change == 'duplicate':
        data['scenarios'][1]['id'] = data['scenarios'][0]['id']
    elif change == 'events':
        data['scenarios'][0]['events'] = []
    else:
        data['scenarios'][0]['name'] = ''
    path = tmp_path / 'bad.json'
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        evaluate(DEFAULT_RULE, path)


def test_evaluation_uses_saved_rule_without_mutating_workspace(tmp_path):
    with TestClient(create_app(tmp_path / 'evaluation.sqlite3')) as client:
        client.post('/api/demo')
        incident = client.get('/api/incidents').json()['incidents'][0]
        client.patch('/api/incidents/' + incident['id'], json={'status': 'confirmed', 'note': 'Keep this review'})
        before = client.get('/api/incidents').json()
        first = client.get('/api/evaluation')
        assert first.status_code == 200
        assert first.json()['metrics']['recall'] == .5
        assert client.get('/api/incidents').json() == before
        client.put('/api/rule', json={**DEFAULT_RULE, 'failure_threshold': 8})
        second = client.get('/api/evaluation').json()
        assert second['rule']['failure_threshold'] == 8
        assert second['metrics']['recall'] == 1/6
        assert second['corpus_sha256'] == first.json()['corpus_sha256']
        assert client.get('/api/events').json()['total'] == before['event_count']


def test_cli_exports_report_and_rejects_invalid_rule(tmp_path):
    root = Path(__file__).resolve().parents[1]
    destination = tmp_path / 'report.json'
    result = subprocess.run([sys.executable, 'evaluation.py', '--output', str(destination)],
                            cwd=root, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(destination.read_text())['metrics']['recall'] == .5
    bad = subprocess.run([sys.executable, 'evaluation.py', '--threshold', '0'],
                         cwd=root, capture_output=True, text=True)
    assert bad.returncode != 0
    assert 'failure_threshold' in bad.stderr
