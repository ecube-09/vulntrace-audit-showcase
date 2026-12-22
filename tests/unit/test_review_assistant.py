import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from vulntrace import review_assistant as assistant
from vulntrace.api import create_app


@pytest.fixture
def client():
    db = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    with db.begin() as c:
        c.exec_driver_sql("""CREATE TABLE reviewed_candidate_findings AS SELECT
            1 id, 2 scan_id, 3 snapshot_id, 'pending' status, 0 sequence, null severity,
            'private.py' path, 4 line_start, 'abc' source_sha256, 'secret note' message,
            'demo' analyzer, 'v1' analyzer_version, 'test' rule_id, 'xyz' fingerprint""")
        c.exec_driver_sql("CREATE TABLE snapshots AS SELECT 3 id, 'sample' git_commit")
    with TestClient(create_app(db), base_url="http://localhost") as session:
        yield session
    db.dispose()


def test_brief_has_local_evidence_only(client, monkeypatch):
    calls = []

    class Local:
        def __init__(self, host, port, timeout):
            assert (host, port, timeout) == ("127.0.0.1", 11434, 15)

        def request(self, method, path, body, headers):
            assert "private.py" not in body and "secret note" not in body
            assert method == "POST" and path == "/api/generate"
            calls.append(json.loads(body))

        def getresponse(self):
            return self

        status = 200

        def read(self, limit):
            return json.dumps({"done": True, "response": '{"topic":"citation"}', "eval_count": 8}).encode()

        def close(self):
            pass

    monkeypatch.setattr(assistant, "HTTPConnection", Local)
    url = "/api/findings/1/brief"
    response = client.post(url, json={"question": "Where is the original line?"})
    assert response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result["trace"]["mode"] == "local"
    assert result["finding"]["source_citation"].endswith("path=private.py&line=4")
    assert result["missing_fields"] == ["severity"]
    assert result["status_explanation"] == assistant.GUIDE["pending"]
    assert result["guidance"] == assistant.GUIDE["citation"]
    assert client.post(url, json={"question": " "}).status_code == 422
    assert client.post(url, json={"question": "x" * 181}).status_code == 422
    assert client.post(url, json={"question": "help", "model": "other"}).status_code == 422
    assert client.post("/api/findings/2/brief", json={"question": "help"}).status_code == 404
    assert len(calls) == 1


@pytest.mark.parametrize("error", [TimeoutError(), ValueError(), KeyError()])
def test_fallback_preserves_review(monkeypatch, error):
    def fail(question):
        raise error

    monkeypatch.setattr(assistant, "semantic", fail)
    result = assistant.answer("JSON download", {"status": "confirmed"})
    assert result["trace"]["mode"] == "unavailable"
    assert result["topic"] == "export"
    assert result["finding"]["status"] == "confirmed"


def test_busy_abstains():
    with assistant.SLOT:
        result = assistant.answer("zzz", {"status": "rejected"})
    assert result["topic"] is None
    assert result["trace"]["mode"] == "busy"
