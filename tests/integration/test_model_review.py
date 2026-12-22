import json
import os

from fastapi.testclient import TestClient

from vulntrace import model_review
from vulntrace.api import create_app
from test_investigation import capture


def test_source_review(pg, tmp_path, monkeypatch):
    line = '    logger.info("password=%s", password)'
    sid = capture(pg, tmp_path, monkeypatch, [
        ("app.py", f"def audit(logger, password):\n{line}\n"),
    ])["snapshot_id"]
    live = os.getenv("VULNTRACE_LIVE_MODEL_TEST") == "1"
    if not live:
        def respond(path, body, timeout=90):
            if path == "/api/show":
                return {"model_info": {"architecture": "fixture"}}
            packet, = json.loads(body["messages"][1]["content"])
            assert packet["file_id"] == 1 and packet["lines"][1] == [2, line]
            item = {"category": "sensitive-logging", "concern": "Logs a password",
                    "remediation": "Omit the password", "uncertainty": "Check logging configuration",
                     "evidence": [{"file_id": 1, "line": 2, "quote": line}]}
            invented = {**item, "evidence": [{"file_id": 2, "line": 2, "quote": line}]}
            wrong_line = {**item, "evidence": [{"file_id": 1, "line": 1, "quote": line}]}
            return {"done": True, "done_reason": "stop", "message": {
                "content": json.dumps({"candidates": [item, invented, wrong_line]})}}
        monkeypatch.setattr(model_review, "ollama", respond)

    with TestClient(create_app(pg), base_url="http://localhost") as client:
        assert "Scan source" in client.get("/").text
        scan = client.post(f"/api/snapshots/{sid}/scans").json()
        url = f"/api/scans/{scan['id']}/model-review"
        assert client.post(url).status_code == 403
        response = client.post(url, headers={"Origin": "http://localhost"})
        assert response.status_code == 201, response.text
        rid = response.json()["id"]
        report = client.get(f"/api/scans/{rid}").json()["report"]
        assert report["coverage"] == "complete"
        assert report["findings"][0]["rule"] == "sensitive-logging"
        assert "Local model review" in client.get(f"/scans/{rid}").text
        if not live:
            assert report["rejected_candidates"] == 2
