"""Metadata-only contract, failure analysis, integrity, and isolation checks."""
import hashlib
import json
from pathlib import Path
from hub.analyzer import classify, compute_confusion_matrix, cluster_failure_signatures
from batch_triage_runner import sha256_file, profile_pickle

FIXTURE = Path(__file__).parents[1] / 'fixtures' / 'sample_telemetry.jsonl'

def test_all_six_outcomes():
    records = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
    assert compute_confusion_matrix(records) == dict(TP=1,TN=1,FP=1,FN=1,ERR=1,TIMEOUT=1,UNKNOWN=0)
    groups = cluster_failure_signatures(records)
    assert {(g['outcome'],g['token']) for g in groups} == {('FP','builtins.set'),('FN','builtins.getattr')}

def test_unknown_and_suspicious_are_not_benign_passes():
    assert classify(dict(expected='BENIGN',verdict='SUSPICIOUS')) == 'UNKNOWN'
    assert classify(dict(expected='UNKNOWN',verdict='BENIGN')) == 'UNKNOWN'
    assert classify(dict(expected='MALICIOUS',verdict='SUSPICIOUS')) == 'FN'

def test_streaming_hash_covers_arbitrary_archives(tmp_path):
    payload = b'arbitrary raw archive bytes' * 150000
    for ext in ('.pkl','.zip','.7z'):
        path=tmp_path / ('model'+ext); path.write_bytes(payload)
        assert sha256_file(path) == hashlib.sha256(payload).hexdigest()

def test_static_profile_does_not_execute_global():
    result = profile_pickle(b'cbuiltins\neval\n(S"1+1"\ntR.')
    assert result['globals'] == ['builtins.eval']
    assert result['op_counts']['REDUCE'] == 1

def test_duplicate_tokens_count_once_per_sample():
    records=[dict(expected='BENIGN',verdict='MALICIOUS',features={'globals':['builtins.set']*2,'stack_globals':['builtins.set']})]
    assert cluster_failure_signatures(records)[0]['count'] == 1

def test_api_missing_baseline_is_explicit(monkeypatch):
    from fastapi.testclient import TestClient
    from hub.app import app
    monkeypatch.setattr(Path, 'is_file', lambda self: False)
    with TestClient(app) as client:
        response = client.post('/api/v1/regression/verify')
    assert response.status_code == 200
    assert response.json()['status'] == 'UNAVAILABLE'
    assert response.json()['regressions_detected'] is None

def test_local_upload_forwards_only_telemetry(monkeypatch):
    from fastapi.testclient import TestClient
    from hub.app import app
    from hub.database import HubStorage
    calls = []
    def upload(self, name, contents):
        calls.append((name, contents))
        return dict(run_id='integration-run', total_samples=6)
    monkeypatch.setattr(HubStorage, 'upload', upload)
    with TestClient(app) as client:
        response = client.post('/api/v1/telemetry/upload', files={'file':('sample.jsonl',FIXTURE.read_bytes(),'application/x-ndjson')})
        rejected = client.post('/api/v1/telemetry/upload', files={'file':('model.pkl',b'binary','application/octet-stream')})
    assert response.status_code == 200
    assert response.json()['total_samples'] == 6
    assert calls[0][1] == FIXTURE.read_bytes()
    assert rejected.status_code == 400
    assert len(calls) == 1
