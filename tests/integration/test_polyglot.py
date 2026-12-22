from fastapi.testclient import TestClient
import pytest

from vulntrace.api import create_app
from vulntrace.indexing import index_source
from vulntrace.verification import verify
from test_assurance import commit, write
from test_investigation import capture


def test_mixed_zip_scan_and_graph(pg, tmp_path, monkeypatch):
    files = [
        ("rules.py", "print(missing_name)\n"),
        ("rules.js", "export function read(input) { return eval(input); }\n"),
        ("view.tsx", "import { read } from './rules.js';\nexport const View = () => <div/>;\n"),
        ("model.ts", "// eval(input) isn't a call here\nexport interface Policy { allowed: boolean }\n"),
        ("net.go", 'package client\nimport "crypto/tls"\nvar config = tls.Config{InsecureSkipVerify: true}\n'),
        ("broken.go", "package client\nfunc broken(\n"),
        ("bad.ts", b"\xff"),
        ("ignored.txt", "eval(input)"),
    ]
    sid = capture(pg, tmp_path, monkeypatch, files)["snapshot_id"]
    assert capture(pg, tmp_path, monkeypatch, reversed(files))["snapshot_id"] == sid
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        base = f"/api/snapshots/{sid}"
        assert {f["path"] for f in client.get(base + "/files").json()} == {p for p, _ in files[:-1]}
        entities = client.get(base + "/components").json()
        names = {e["qualified_name"] for e in entities}
        assert {"read", "View", "Policy", "crypto/tls"} <= names
        structure = client.get(base + "/structure").json()
        assert any(e["from"] == "file:view.tsx" and e["to"] == "file:rules.js" for e in structure["edges"])
        assert set(structure["skipped"]) == {"bad.ts", "broken.go"}
        saved = client.post(base + "/scans").json()
        assert client.post(base + "/scans").json()["id"] == saved["id"]
        report = saved["report"]
        assert report["scanned_files"] == 5
        assert report["skipped_files"] == ["bad.ts", "broken.go"]
        assert sorted(f["rule"] for f in report["findings"]) == ["F821", "GO-TLS-VERIFY", "JS-EVAL"]
        candidates = client.get(f"/api/scans/{saved['id']}/findings").json()["findings"]
        for f in candidates:
            assert f["analyzer"] == ("ruff" if f["path"].endswith(".py") else "vulntrace-tree-sitter")
            assert client.get(f["source_citation"]).json()["sha256"] == f["source_sha256"]


def test_browser_password_recommendation_in_export(pg, tmp_path, monkeypatch):
    path = "room-HEAD/public/proof.mjs"
    original = 'export const read = password => password === "synthetic-fixture";'
    fixed = 'export const read = password => fetch("/api/proof", {method: "POST", body: password});'
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        for code in (original, fixed):
            sid = capture(pg, tmp_path, monkeypatch, [(path, code)])["snapshot_id"]
            scan = client.post(f"/api/snapshots/{sid}/scans").json()
            results = client.get(f"/api/scans/{scan['id']}/export").json()["findings"]
            if code == original:
                row, = results
                assert (row["rule_id"], row["path"], row["line_start"]) == ("JS-CLIENT-PASSWORD", path, 1)
                assert "server-only password hash" in row["suggested_action"]
                assert "synthetic-fixture" not in str(results)
            else:
                assert results == []


def test_go_review_evidence_and_revision_impact(pg, tmp_path):
    impl = tmp_path / "policy.go"
    impl.write_text("package policy\ntype Policy struct{}\nfunc (p Policy) Allow() bool { return false }\n")
    (tmp_path / "policy_test.go").write_text('package policy\nimport "testing"\nfunc TestPolicy(t *testing.T) {}\n')
    base = commit(tmp_path, pg)
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        snap, = client.get("/api/snapshots").json()
        iid = write(client, f"repositories/{snap['repository_id']}/invariants", key="policy",
                    category="authentication", title="Policy", description="Reviewed policy", actor="test")["invariant_id"]
        entities = client.get(f"/api/snapshots/{base}/components").json()
        ids = {(e["kind"], e["qualified_name"]): e["component_id"] for e in entities}
        tid = ids["test_candidate", "TestPolicy"]
        for cid in (tid, ids["function", "Policy.Allow"]):
            m = write(client, f"snapshots/{base}/mappings", dependency_id=cid, invariant_id=iid,
                      version=1, actor="test", rationale="policy")
            write(client, f"mappings/{m['id']}/reviews", status="confirmed", expected_sequence=0,
                  actor="test", rationale="checked")
        run = verify(pg, base)["report"]
        assert not run["checks"] and "pytest only" in run["blocked"][0]["reason"]
        xml = ('<testsuite tests="1" errors="0" skipped="0" failures="0">'
               '<testcase file="policy_test.go" name="TestPolicy"/></testsuite>')
        payload = dict(run_id="external", invariant_id=iid, version=1, test_id=tid, actor="test",
                       executed_at="2026-01-01T00:00:00Z", environment_digest="a"*64,
                       git_commit=snap["git_commit"], exit_code=0, report_xml=xml)
        endpoint = f"snapshots/{base}/evidence"
        assert client.post("/api/" + endpoint, json={**payload, "report_xml": xml.replace("policy_test", "other")}).status_code == 409
        assert write(client, endpoint, **payload)["outcome"] == "passed"
        failed = xml.replace('failures="0"', 'failures="1"').replace(
            'name="TestPolicy"/>', 'name="TestPolicy"><failure type="AssertionError"/></testcase>')
        for marker, outcome in [("RuntimeError", "inconclusive"), ("AssertionError", "failed")]:
            observed = write(client, endpoint, **{**payload, "run_id": marker, "exit_code": 1,
                                                  "report_xml": failed.replace("AssertionError", marker)})
            assert observed["outcome"] == outcome
        impl.write_text(impl.read_text().replace("false", "true"))
        target = commit(tmp_path, pg)
        impact = write(client, f"snapshots/{base}/impact/{target}")
        assert [c["qualified_name"] for c in impact["report"]["changes"]] == ["Policy.Allow"]
        assert impact["report"]["affected"][0]["base_tests"] == [tid]
        state, = write(client, f"snapshots/{base}/assess/{target}", environment_digest="a"*64)["report"]["invariants"]
        assert state["state"] == "stale"


@pytest.mark.parametrize("path,source,kind,name", [
    ("suite.test.mts", "test('owner', () => {});", "test_candidate", "owner"),
    ("component.jsx", "class Panel { render() { return <div/>; } }", "function", "Panel.render"),
    ("policy.go", "package p\ntype Rule[T any] struct{}\nfunc (r *Rule[T]) Read() {}\n", "function", "Rule.Read"),
])
def test_language_declarations(path, source, kind, name):
    result = index_source(path, source.encode())
    assert not result.warnings
    assert (kind, name) in [(e.kind, e.qualified_name) for e in result.entities]
