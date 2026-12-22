import asyncio
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import os
from pathlib import Path
import stat
import socket
import subprocess
import sys
from threading import Barrier
import time
from uuid import uuid4
from urllib.request import urlopen
from urllib.parse import urlsplit
from zipfile import ZipFile, ZipInfo

from fastapi.testclient import TestClient
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
import pytest
from sqlalchemy.exc import DBAPIError

from vulntrace import archive
from vulntrace.api import create_app
from vulntrace.verification import verify


def zipped(files):
    stream = BytesIO()
    with ZipFile(stream, "w") as z:
        for name, contents in files:
            z.writestr(name, contents)
    return stream.getvalue()


@pytest.mark.parametrize("entries", [[("../outside", "")], [(".git/config", "")],
                                    [("a", ""), ("a/b", "")], [("A/x", ""), ("a/y", "")],
                                    [("C:\\test", "")], [("large", b"x" * (8*1024*1024+1))]])
def test_reject_unsafe_zip(entries):
    with pytest.raises(ValueError):
        archive.members(zipped(entries))


def test_zip_special_files():
    link = ZipInfo("linked")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(ValueError, match="member type"):
        archive.members(zipped([(link, "/somewhere")]))


def capture(pg, tmp_path, monkeypatch, files):
    monkeypatch.setenv("VULNTRACE_ARCHIVE_DIR", str(tmp_path / "managed"))
    p = tmp_path / "app.zip"
    p.write_bytes(zipped(files))
    return archive.import_zip(pg, p, "service")


def test_scan_and_read_only_model_protocol(pg, tmp_path, monkeypatch):
    files = [("src/order.py", "def order():\n    return missing_total\n"), ("broken.py", "def !")]
    sid = capture(pg, tmp_path, monkeypatch, files)["snapshot_id"]
    assert capture(pg, tmp_path, monkeypatch, reversed(files))["snapshot_id"] == sid
    with TestClient(create_app(pg), base_url="http://localhost") as c:
        resp = c.post(f"/api/snapshots/{sid}/scans")
        assert resp.is_success, resp.text
        scan = resp.json()
        assert c.post(f"/api/snapshots/{sid}/scans").json()["id"] == scan["id"]
        finding = next(f for f in scan["report"]["findings"] if f["rule"] == "F821")
        assert c.get(finding["citation"]).json()["sha256"] == finding["sha256"]
        assert any(f["path"] == "broken.py" for f in scan["report"]["findings"])
        assert c.get(f"/api/snapshots/{sid}/source", params={"path": "../../etc/passwd","line": 1}).status_code == 404

    async def exchange():
        params = StdioServerParameters(command=str(Path(sys.executable).with_name("vulntrace-mcp")),
                                       env={"VULNTRACE_DATABASE_URL": os.environ["VULNTRACE_DATABASE_URL"]})
        async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            assert len(tools) >= 5 and all(t.annotations.readOnlyHint for t in tools)
            matches = await session.call_tool("find_components", {"snapshot_id":sid, "name":"order"})
            assert not matches.isError and "src/order.py" in matches.content[0].text
            catalog = await session.call_tool("list_snapshots", {})
            assert not catalog.isError and "git_commit" in catalog.content[0].text
            result = await session.call_tool("scan_findings", {"snapshot_id": sid, "scan_id": scan["id"]})
            assert not result.isError and "F821" in result.content[0].text
            result = await session.call_tool("source_excerpt", {"snapshot_id": sid, "path": "src/order.py","line": 2})
            assert not result.isError and "return missing_total" in result.content[0].text
            invalid = await session.call_tool("scan_findings", {"snapshot_id": sid+1, "scan_id": scan["id"]})
            assert invalid.isError
    asyncio.run(exchange())


def test_offline_requests_advisory(pg, tmp_path, monkeypatch):
    def metadata(version, title="requests"):
        return f'__title__ = "{title}"\n__version__ = "{version}"\n'

    affected = "vendor/requests/__version__.py"
    sid = capture(pg, tmp_path, monkeypatch, [
        (affected, metadata("2.9.0")),
        ("src/requests/__version__.py", metadata("2.32.0")),
        ("later/requests/__version__.py", metadata("2.100.0")),
        ("other/__version__.py", metadata("2.31.0")),
        ("unrelated/requests/__version__.py", metadata("2.31.0", title="different")),
        ("unknown/requests/__version__.py", metadata("development")),
    ])["snapshot_id"]
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        scan = client.post(f"/api/snapshots/{sid}/scans").json()
        finding, = scan["report"]["findings"]
        assert (finding["path"], finding["line"], finding["rule"]) == (affected, 2, "CVE-2024-35195")
        assert finding["kind"] == "advisory_version_match"
        assert client.get(finding["citation"]).json()["sha256"] == finding["sha256"]
        assert client.post(f"/api/snapshots/{sid}/scans").json()["id"] == scan["id"]
        candidate, = client.get(f"/api/scans/{scan['id']}/findings").json()["findings"]
        assert candidate["analyzer"] == "vulntrace-advisory"
        assert candidate["kind"] == "advisory_version_match"
        assert candidate["severity"] is None


def test_scan_candidates_preserve_source_and_are_idempotent(pg, tmp_path, monkeypatch):
    sid = capture(pg, tmp_path, monkeypatch, [("code.py", "first = missing\nsecond = absent\n")])["snapshot_id"]
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        scan_url = f"/api/snapshots/{sid}/scans"
        saved = client.post(scan_url).json()
        listing = f"/api/scans/{saved['id']}/findings"
        page = client.get(listing, params={"limit": 1})
        assert page.status_code == 200, page.text
        first, = page.json()["findings"]
        cursor = page.json()["next_after_ordinal"]
        assert cursor == first["ordinal"] == 1
        second_page = client.get(listing, params={"after_ordinal": cursor, "limit": 1}).json()
        assert second_page["findings"][0]["line_start"] == 2
        assert second_page["next_after_ordinal"] is None
        assert client.get(listing, params={"limit": 101}).status_code == 422
        assert client.get("/api/scans/999999/findings").status_code == 404

        detail = client.get(f"/api/findings/{first['id']}").json()
        candidate = detail["finding"]
        assert candidate["snapshot_id"] == sid
        assert candidate["git_commit"] == saved["report"]["git_commit"]
        assert candidate["analyzer"] == "ruff" and candidate["rule_id"] == "F821"
        assert candidate["analyzer_version"] == saved["report"]["version"]
        assert (candidate["line_start"], candidate["column_start"], candidate["column_end"]) == (1, 9, 16)
        assert candidate["raw"]["code"] == "F821" and candidate["raw"]["filename"] == "code.py"
        assert candidate["raw"]["severity"] == candidate["severity"]
        assert candidate["raw_format"] == "ruff-json-lines"
        assert client.get(candidate["source_citation"]).json()["sha256"] == candidate["source_sha256"]
        assert len(candidate["fingerprint"]) == 64
        assert (candidate["status"], candidate["sequence"], detail["reviews"]) == ("pending", 0, [])
        assert client.post(scan_url).json() == saved
        assert client.get(listing, params={"limit": 1}).json() == page.json()

        clean = capture(pg, tmp_path, monkeypatch, [("code.py", "value = 1\n")])["snapshot_id"]
        clean_scan = client.post(f"/api/snapshots/{clean}/scans").json()
        assert client.get(f"/api/scans/{clean_scan['id']}/findings").json()["findings"] == []


def test_candidate_review_decisions_are_explicit_and_append_only(pg, tmp_path, monkeypatch):
    sid = capture(pg, tmp_path, monkeypatch, [("code.py", "value = missing\n")])["snapshot_id"]
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        scan = client.post(f"/api/snapshots/{sid}/scans").json()
        candidate, = client.get(f"/api/scans/{scan['id']}/findings").json()["findings"]
        path = f"/api/findings/{candidate['id']}"
        decision = {"expected_sequence": 0, "status": "confirmed", "actor": "reviewer", "rationale": "Checked source"}
        assert client.post(path + "/reviews", json={**decision, "status": "pending"}).status_code == 422
        assert client.post(path + "/reviews", json={**decision, "rationale": "  "}).status_code == 422
        assert client.get("/api/findings/999999").status_code == 404
        assert client.post("/api/findings/999999/reviews", json=decision).status_code == 404
        for sequence, status in enumerate(("confirmed", "unresolved", "rejected"), 1):
            body = {**decision, "expected_sequence": sequence - 1, "status": status}
            response = client.post(path + "/reviews", json=body)
            assert response.status_code == 201, response.text
            assert response.json()["sequence"] == sequence
            assert client.post(path + "/reviews", json=body).status_code == 409
            assert client.post(path + "/reviews", json={**body, "expected_sequence": sequence}).status_code == 409
        detail = client.get(path).json()
        assert detail["finding"]["status"] == "rejected"
        download = client.get(f"/api/scans/{scan['id']}/export")
        assert download.headers["content-disposition"].startswith("attachment")
        report = download.json()
        assert report["scan"]["digest"] == scan["digest"]
        assert report["review_counts"] == dict(pending=0, confirmed=0, rejected=1, unresolved=0)
        item, = report["findings"]
        assert item["raw"] == detail["finding"]["raw"]
        assert item["review"]["sequence"] == 3
        assert item["review"]["rationale"] == decision["rationale"]
        assert client.get("/api/scans/999999/export").status_code == 404
        assert [(r["sequence"], r["status"], r["actor"]) for r in detail["reviews"]] == [
            (1, "confirmed", "reviewer"), (2, "unresolved", "reviewer"), (3, "rejected", "reviewer")
        ]
        assert [r["sequence"] for r in client.get(path, params={"after_sequence": 2}).json()["reviews"]] == [3]
        assert client.get(f"/api/scans/{scan['id']}").json() == scan

        start = Barrier(2)

        def submit(status):
            start.wait(timeout=5)
            return client.post(path + "/reviews", json={**decision, "expected_sequence": 3, "status": status})

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(submit, ("confirmed", "unresolved")))
        assert sorted(r.status_code for r in responses) == [201, 409]
        latest = client.get(path, params={"after_sequence": 3}).json()
        assert latest["finding"]["sequence"] == 4
        assert [r["status"] for r in latest["reviews"]] == [latest["finding"]["status"]]

    for sql in ("UPDATE candidate_findings SET message='edited'",
                "DELETE FROM candidate_findings",
                "UPDATE candidate_reviews SET rationale='edited'",
                "DELETE FROM candidate_reviews"):
        with pytest.raises(DBAPIError, match="immutable"), pg.begin() as connection:
            connection.exec_driver_sql(sql)


@pytest.mark.parametrize("pg", ["0009_web_runs"], indirect=True)
def test_candidate_migration_preserves_historical_scans(pg, tmp_path, monkeypatch):
    sid = capture(pg, tmp_path, monkeypatch, [("legacy.py", "value = missing\n")])["snapshot_id"]
    with pg.begin() as connection:
        record = connection.exec_driver_sql("""INSERT INTO scans(snapshot_id,digest,report)
            SELECT s.id, 'original-digest', jsonb_build_object('scanner','ruff','version','legacy',
              'git_commit',s.git_commit,'findings',jsonb_build_array(jsonb_build_object(
                'rule','F821','message','Undefined name','path',f.path,'line',1,'column',9,
                'sha256',f.sha256,'citation','/legacy-citation')))
            FROM snapshots s JOIN source_files f ON f.snapshot_id=s.id WHERE s.id=%s
            RETURNING id,digest,report""", (sid,)).mappings().one()
    alembic = [sys.executable, "-m", "alembic"]
    subprocess.run([*alembic, "upgrade", "head"], check=True)
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        url = f"/api/scans/{record['id']}"
        old = client.get(url).json()
        assert (old["digest"], old["report"]) == (record["digest"], record["report"])
        first, = client.get(url + "/findings").json()["findings"]
        candidate = client.get(f"/api/findings/{first['id']}").json()["finding"]
        assert candidate["raw_format"] == "scan-finding"
        assert candidate["raw"] == record["report"]["findings"][0]
        assert candidate["line_end"] is None and candidate["severity"] is None
        assert client.get(candidate["source_citation"]).json()["sha256"] == candidate["source_sha256"]
        subprocess.run([*alembic, "downgrade", "0010_candidate_findings"], check=True)
        subprocess.run([*alembic, "upgrade", "head"], check=True)
        assert client.get(url + "/findings").json()["findings"] == [first]


@pytest.mark.skipif(os.getenv("VULNTRACE_TEST_RUNNER") != "1", reason="Requires the local Docker runner")
def test_archive_to_cited_report(pg, tmp_path, monkeypatch):
    code = "def owner(a,b): return a == b\ndef active(user): return bool(user)\n"
    tests = ("from controls import owner, active\n"
             "class Policy:\n def check(self): return False\n"
             "class Ownership(Policy):\n def check(self): return owner(1,2)\n"
             "def invoke(policy): return policy.check()\n"
             "def test_owner(): assert not invoke(Ownership())\n"
             "def test_active(): assert not active('')\n")
    def snapshot(body):
        return capture(pg, tmp_path, monkeypatch, [("controls.py", body), ("test_ops.py", tests)])["snapshot_id"]
    base = snapshot(code)
    target = snapshot(code.replace("a == b", "True") + "def balance(): return absent\n")
    with TestClient(create_app(pg), base_url="http://localhost", client=("127.0.0.1",50000)) as c:
        def post(path, **body):
            r = c.post("/api/"+path, json=body)
            assert r.is_success, r.text
            return r.json()
        repo = c.get("/api/snapshots").json()[0]["repository_id"]
        for name, category in [("owner","resource_ownership"), ("active","authentication")]:
            iid = post(f"repositories/{repo}/invariants", key=name, category=category, title=name,
                       description=name, actor="operator")["invariant_id"]
            for sid in [base, target]:
                for e in c.get(f"/api/snapshots/{sid}/components").json():
                    if (e["kind"],e["qualified_name"]) not in {("function",name),("test_candidate","test_"+name)}:
                        continue
                    m = post(f"snapshots/{sid}/mappings", dependency_id=e["component_id"], invariant_id=iid,
                             version=1, actor="operator", rationale="Fixture contract")
                    post(f"mappings/{m['id']}/reviews", expected_sequence=0, status="confirmed",
                         actor="reviewer", rationale="Reviewed")
        baseline = verify(pg, base)
        assert [v["outcome"] for v in baseline["report"]["checks"]] == ["passed","passed"]
        comparison = post(f"snapshots/{base}/impact/{target}")
        record = f"/api/impact/{comparison['id']}"
        diff = c.get(record+"/diff",params={"path":"controls.py"}).json()
        assert diff["origins"][0]["sid"] == base and "-def owner(a,b): return a == b" in diff["lines"]
        assert c.get(record+"/diff",params={"path":"../outside.py"}).status_code == 404
        note = {"request_id":str(uuid4()),"actor":"Reviewer","body":"Check ownership on target"}
        saved_note = c.post(record+"/notes",json=note).json()
        assert saved_note["body"] == note["body"]
        assert c.post(record+"/notes",json=note).json()==saved_note
        assert c.post(record+"/notes",json={**note,"body":"different"}).status_code==409
        assert len(c.get(record+"/notes").json())==1
        assert c.get("/api/workspace/history?kind=note").json()[0]["sid"]==target
        if os.getenv("VULNTRACE_TEST_BROWSER"):
            check_comparison_browser(c, comparison, target_has_run=False)
        launch_url = f"/api/snapshots/{target}/verify"
        payload = {"request_id":str(uuid4()),"impact_id":comparison["id"]}
        monkeypatch.delenv("VULNTRACE_WEB_VERIFY",raising=False)
        assert c.post(launch_url,json=payload).status_code==403
        monkeypatch.setenv("VULNTRACE_WEB_VERIFY","1")
        assert c.post(launch_url,json=payload,headers={"Origin":"https://example.com"}).status_code==403
        headers={"Origin":"http://localhost"}
        launched = c.post(launch_url,json=payload,headers=headers)
        assert launched.is_success, launched.text
        assert c.post(launch_url,json=payload,headers=headers).json()==launched.json()
        result = c.get(f"/api/verification-runs/{payload['request_id']}").json()
        check, = result["report"]["checks"]
        assert (check["node"], check["outcome"]) == ("test_ops.py::test_owner", "failed")
        symbols = {e["component_id"]: e["qualified_name"] for e in c.get(f"/api/snapshots/{target}/components").json()}
        observed = {(symbols[e["caller"]], symbols[e["callee"]]) for e in check["dispatch"]["edges"]}
        assert check["dispatch"]["profiled"] and ("invoke","Ownership.check") in observed
        assert ("invoke","Policy.check") not in observed and ("Ownership.check","owner") in observed
        env = result["report"]["environment_digest"]
        a = post(f"snapshots/{base}/assess/{target}", environment_digest=env)
        before = post(f"assessments/{a['id']}/reports")
        scan = post(f"snapshots/{target}/scans")
        assert [f["rule"] for f in scan["report"]["findings"]] == ["F821"]
        after = post(f"assessments/{a['id']}/reports")
        assert after == post(f"assessments/{a['id']}/reports") and before["id"] != after["id"]
        assert c.get(f"/api/reports/{before['id']}").json() == before
        r = after["report"]
        assert r["counts"] == {"failed":1, "verified":1}
        assert {v["key"]: v["checks"][0]["basis"] for v in r["invariants"]} == {
            "owner": "target_run", "active": "baseline_run"}
        assert r["archive_inputs"] and r["static_scans"][0]["findings"] == 1
        exported = c.get(record+"/export").json()
        assert exported["comparison"]["digest"]==comparison["digest"] and exported["reviewer_notes"]==[saved_note]
        assert [e["outcome"] for e in exported["revisions"]["target"]["observations"]]==["failed"]
        assert len(exported["revisions"]["base"]["observations"])==2
        assert c.get(record+"/structure",params={"change":"retained","relation":"imports"}).json()["total"]==1
        for v in [*r["static_scans"], *r["test_evidence"], *r["related_runs_at_publication"]]:
            assert c.get(v["citation"]).status_code == 200
        assert c.get(r["related_runs_at_publication"][0]["impact_citation"]).status_code == 200
        assert c.get(f"/reports/{after['id']}").status_code == 200
        summary = c.get("/api/workspace/overview").json()
        assert summary["counts"]["attention_runs"] == 1
        assert summary["runs"][0]["id"] == result["id"]
        assert summary["comparisons"][0]["target_id"] == target
        records = c.get("/api/workspace/history?kind=evidence").json()
        assert {v["sid"] for v in records} == {base, target}
        assert all(v["kind"] == "evidence" for v in records)
        if os.getenv("VULNTRACE_TEST_BROWSER"):
            check_comparison_browser(c, comparison, target_has_run=True)


def check_comparison_browser(client, comparison, target_has_run):
    """Serve the browser from this test's actual FastAPI app and isolated PostgreSQL schema."""
    from playwright.sync_api import expect, sync_playwright

    def serve(route):
        parts = urlsplit(route.request.url)
        response = client.request(route.request.method, parts.path + ("?" + parts.query if parts.query else ""),
                                  content=route.request.post_data,
                                  headers={k:v for k,v in route.request.headers.items()
                                           if k in ("content-type", "origin")})
        route.fulfill(status=response.status_code, body=response.content,
                      content_type=response.headers.get("content-type", "text/plain"))

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ["VULNTRACE_TEST_BROWSER"])
        page = browser.new_page(viewport={"width":1440, "height":900})
        page.route("http://localhost/**", serve)
        page.goto(f"http://localhost/comparisons?impact={comparison['id']}")
        page.get_by_label("Changed file",exact=True).select_option("controls.py")
        expect(page.locator(".source-diff")).to_contain_text("-def owner(a,b): return a == b")
        expect(page.locator("#notes")).to_contain_text("Check ownership on target")
        if target_has_run:
            form = page.locator(".note-form")
            form.get_by_label("Reviewer").fill("Verifier")
            form.get_by_label("Note", exact=True).fill("Target result inspected.")
            form.get_by_role("button", name="Save note").press("Enter")
            expect(page.locator("#notes article").first).to_contain_text("Target result inspected.")
        page.get_by_text("Structural relationship changes",exact=True).click()
        page.get_by_label("Reference state").select_option("retained")
        expect(page.get_by_text("No matching references.",exact=True)).to_have_count(0)
        expect(page.locator("details").filter(has=page.get_by_label("Reference state")).get_by_role("cell",name="retained",exact=True).first).to_be_visible()
        row = page.locator(".comparison-impact tbody tr").filter(has_text="owner")
        expect(row.locator("td").first).to_contain_text("passed")
        target = row.locator("td").last
        if target_has_run:
            expect(target).to_contain_text("failed")
        else:
            expect(target).to_contain_text("No observation")
            expect(target.get_by_role("link")).to_have_count(0)
        trace = page.locator(".comparison-inspector a").filter(has_text="Trace component").last
        trace.click()
        page.get_by_role("button", name="Trace security impact").click()
        page.get_by_role("button", name="Inspect requirement owner", exact=True).click()
        inspector = page.get_by_role("region", name="Inspector")
        if target_has_run:
            inspector.get_by_role("link", name="Evidence #").click()
            page.get_by_role("heading", name="JUnit diagnostic").wait_for()
            sid = comparison["target_id"]
            run = client.get(f"/api/snapshots/{sid}/history").json()["verification_runs"][-1]["id"]
            page.goto(f"http://localhost/graph?sid={sid}&run={run}")
            page.get_by_label("Relationship", exact=False).select_option("runtime dispatch")
            page.get_by_role("button",name="Inspect runtime dispatch: invoke to Ownership.check",exact=True).click()
            expect(page.locator(".graph-inspector")).to_contain_text("test_ops.py::test_owner")
        else:
            expect(inspector.get_by_role("link", name="Evidence #")).to_have_count(0)
        browser.close()


@pytest.mark.skipif(not os.getenv("VULNTRACE_TEST_BROWSER"), reason="Set VULNTRACE_TEST_BROWSER to Chromium/Edge")
def test_browser_intake_review_scan_and_report(pg, tmp_path, monkeypatch):
    from playwright.sync_api import sync_playwright

    monkeypatch.setenv("VULNTRACE_ARCHIVE_DIR", str(tmp_path / "managed"))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "vulntrace.api:app", "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                with urlopen(url, timeout=1):
                    break
            except OSError:
                if proc.poll() is not None:
                    raise RuntimeError("Test API exited before startup")
                time.sleep(.05)
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.environ["VULNTRACE_TEST_BROWSER"])
            page = browser.new_page(viewport={"width":390,"height":844}, reduced_motion="reduce")
            page.set_default_timeout(5000)
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url)
            page.get_by_role("heading", name="No comparisons yet").wait_for()
            page.goto(url + "/intake")
            page.get_by_label("Collection name").fill("browser-fixture")
            page.get_by_label("Repository files").set_input_files({
                "name":"source.zip","mimeType":"application/zip","buffer": zipped([
                    ("ledger.py", "def balance(): return missing_total\n")])})
            page.get_by_role("button", name="Import snapshot").click()
            page.wait_for_url("**/inspect/*")
            snapshot_url = page.url
            page.get_by_text("Define an invariant", exact=True).click()
            form = page.locator("[data-json]").first
            for name, value in [("Key","owner"),("Title","Owner check"),("Requirement","Owner must match"),("Author","operator")]:
                form.get_by_label(name, exact=True).fill(value)
            form.get_by_role("button").click()
            page.wait_for_selector("summary:text('Invariant definitions (1)')")
            page.get_by_text("Propose a mapping", exact=True).click()
            form = page.locator("form[data-json]").last
            form.get_by_label("Dependency component ID", exact=True).fill("1")
            form.get_by_label("Dependent", exact=True).select_option(label="owner v1")
            form.get_by_label("Author").fill("operator")
            form.get_by_label("Reason").fill("Review this function")
            form.get_by_role("button").click()
            page.get_by_text("Review a mapping", exact=True).click()
            form = page.locator("form[data-review]")
            form.get_by_label("Decision").select_option("confirmed")
            form.get_by_label("Reviewer").fill("reviewer")
            form.get_by_label("Reason").fill("Checked function")
            form.get_by_role("button").click()
            page.locator(".edge .confirmed").wait_for()
            page.locator(".edge .node").first.click()
            page.get_by_role("heading",name="owner v1").wait_for()
            page.goto(snapshot_url)
            page.get_by_role("button", name="Run static scan").click()
            page.get_by_role("link", name="Review finding #").click()
            finding_url = page.url
            other = browser.new_page()
            other.goto(finding_url)

            def save_decision(tab, status):
                tab.get_by_label("Decision", exact=True).select_option(status)
                tab.get_by_label("Reviewer", exact=True).fill("scanner reviewer")
                tab.get_by_label("Rationale").fill("Checked the stored source")
                tab.get_by_role("button", name="Save finding review").click()

            save_decision(page, "unresolved")
            page.get_by_role("heading", name="#1 · unresolved").wait_for()
            save_decision(other, "confirmed")
            other.get_by_text("Stale or redundant finding review", exact=False).wait_for()
            other.close()
            save_decision(page, "confirmed")
            page.get_by_role("heading", name="#2 · confirmed").wait_for()
            page.goto(url + "/history?kind=finding%20review")
            page.get_by_role("link", name="F821 unresolved by scanner reviewer").click()
            assert page.url.endswith("#decision-1")
            page.get_by_role("link", name="Scan 1", exact=True).click()
            page.get_by_text("Review: confirmed", exact=False).first.wait_for()
            page.get_by_role("link", name="ledger.py:1:").click()
            page.locator("pre.source .selected").wait_for()
            assert "missing_total" in page.locator("pre.source").inner_text()
            page.goto(snapshot_url)
            page.get_by_text("Assess this target", exact=True).click()
            page.get_by_label("Environment digest").fill("a"*64)
            page.get_by_role("button", name="Save assessment").click()
            page.get_by_role("button", name="Publish report").click()
            page.get_by_text("unverified", exact=True).wait_for()
            assert page.get_by_role("link", name="Download JSON").count() == 1
            page.goto(url + "/history?kind=report")
            page.get_by_role("link", name="Assurance report published").click()
            page.get_by_role("link", name="Download JSON").wait_for()
            page.goto(url + "/search?q=balance")
            page.locator(".search-result").first.click()
            page.get_by_role("heading", name="Source excerpt").wait_for()
            assert "missing_total" in page.locator(".repo-code-line").all_text_contents()[0]
            for width in (320,390,768,1024,1440):
                page.set_viewport_size({"width":width,"height":900})
                for path in ["/", "/intake", "/reports", "/reports/1", "/inspect/1", "/scans/1", "/findings/1"]:
                    page.goto(url+path)
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (path,width)
            assert not errors
            browser.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)
