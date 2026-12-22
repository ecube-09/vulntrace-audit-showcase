from pathlib import Path
import shutil
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest

from vulntrace.api import create_app
from vulntrace.store import import_commit, inspect_snapshot


def fixture_commit(root):
    root.mkdir()
    shutil.copy(Path(__file__).parents[1] / "fixtures/shared_controls/service.py", root)

    def git(*args):
        return subprocess.check_output(["git", "-c", "user.name=Fixture", "-c",
                                        "user.email=test@localhost", "-c", "core.hooksPath=/dev/null",
                                        "-c", "commit.gpgSign=false", *args], cwd=root, text=True).strip()

    git("init", "-q")
    git("add", "service.py")
    git("commit", "-qm", "Shared authentication and independent ownership")
    return git("rev-parse", "HEAD")


@pytest.fixture
def client(pg):
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        yield client


def post(client, path, data, expected=201):
    response = client.post("/api/" + path, json=data)
    assert response.status_code == expected, response.text
    return response.json()


def invariant(client, repo, key, category):
    return post(client, f"repositories/{repo}/invariants", {
        "key": key, "category": category, "title": key, "description": f"Require {key} for this operation",
        "actor": "designer"})["invariant_id"]


def test_shared_middleware_returns_only_confirmed_dependent_invariants(pg, client, tmp_path):
    root = tmp_path / "app"
    commit = fixture_commit(root)
    sid = import_commit(pg, root, commit)
    snap = f"snapshots/{sid}"
    repo = client.get("/api/snapshots").json()[0]["repository_id"]
    components = {(e["kind"], e["qualified_name"]): e["component_id"]
                  for e in client.get(f"/api/{snap}/components").json()}
    auth = components["function", "authenticate"]
    owner = components["function", "require_owner"]
    account, settings = (components["route", name] for name in ("account", "settings"))
    ia, ib, io = (invariant(client, repo, key, category) for key, category in [
        ("account-login", "authentication"), ("settings-login", "authentication"),
        ("own-record", "resource_ownership")])

    def propose(dependency, **target):
        m = post(client, f"{snap}/mappings", {"dependency_id": dependency, **target,
                 "actor": "author", "rationale": "Manually inspected fixture commit"})
        assert m["status"] == "pending" and m["snapshot_id"] == sid
        return m["id"]

    def review(mid, status="confirmed", sequence=0, expected=201):
        return post(client, f"mappings/{mid}/reviews", {"actor": "reviewer", "rationale": "Source review",
                    "expected_sequence": sequence, "status": status}, expected)

    def trace(cid):
        response = client.get(f"/api/{snap}/trace/{cid}")
        assert response.json()["git_commit"] == commit
        return response.json()["invariants"]

    a, b = propose(auth, dependent_id=account), propose(auth, dependent_id=settings)
    va, vb = propose(account, invariant_id=ia, version=1), propose(settings, invariant_id=ib, version=1)
    vo = propose(owner, invariant_id=io, version=1)
    false_link = propose(auth, dependent_id=owner)
    for edge in (a, b, va, vo):
        review(edge)
    assert [x["invariant_id"] for x in trace(auth)] == [ia]  # pending vb and false_link excluded
    review(vb)
    review(false_link, "rejected")
    expected = [(ia, [a, va]), (ib, [b, vb])]
    assert [(v["invariant_id"], [h["mapping_id"] for h in v["mapping_path"]])
            for v in trace(auth)] == expected
    assert all(h["review_sequence"] == 1 for v in trace(auth) for h in v["mapping_path"])
    assert [v["invariant_id"] for v in trace(owner)] == [io]

    d = {"expected_version": 1, "title": "Revised account requirement",
         "description": "Require a current account session", "actor": "designer"}
    v2 = post(client, f"invariants/{ia}/versions", d)
    assert (v2["invariant_id"], v2["version"]) == (ia, 2)
    post(client, f"invariants/{ia}/versions", d, 409)
    assert [v["version"] for v in trace(auth)] == [1, 1]  # old edges never float
    review(b, "rejected", 0, 409)
    review(b, "rejected", 1)
    assert [x["invariant_id"] for x in trace(auth)] == [ia]
    audit = client.get(f"/api/mappings/{b}").json()
    assert audit["mapping"]["proposed_by"] == "author"
    assert [(r["status"], r["sequence"], r["actor"]) for r in audit["reviews"]] == [
        ("confirmed", 1, "reviewer"), ("rejected", 2, "reviewer")]

    # Even a cyclic reviewed component graph terminates; a direct path wins over a longer one.
    review(propose(account, dependent_id=auth))
    direct = propose(auth, invariant_id=ia, version=1)
    review(direct)
    assert [x["mapping_path"] for x in trace(auth)] == [[{"mapping_id": direct, "review_sequence": 1}]]
    source = client.get(f"/inspect/{sid}")
    assert source.status_code == 200 and "service.py" in source.text
    assert "Revised account requirement" not in source.text
    legacy = client.get(f"/inspect/{sid}/trace/{auth}", follow_redirects=False)
    assert legacy.status_code == 307 and legacy.headers["location"] == f"/inspect/{sid}"


def test_scope_and_write_validation(pg, client, tmp_path):
    first = tmp_path / "one"
    commit = fixture_commit(first)
    sid = import_commit(pg, first, commit)
    clone = tmp_path / "two"
    shutil.copytree(first, clone)
    other = import_commit(pg, clone, commit)
    snaps = client.get("/api/snapshots").json()
    cid, foreign = [client.get(f"/api/snapshots/{s}/components").json()[0]["component_id"]
                    for s in (sid, other)]
    tenant = invariant(client, snaps[1]["repository_id"], "tenant", "multi_tenant_isolation")
    invariant(client, snaps[0]["repository_id"], "role", "role_based_authorization")
    path = f"snapshots/{sid}/mappings"
    base = {"dependency_id": cid, "rationale": "fixture", "actor": "operator"}
    post(client, path, {**base, "dependent_id": foreign}, 404)
    post(client, path, {**base, "invariant_id": tenant, "version": 1}, 404)
    post(client, path, {**base, "dependent_id": cid}, 422)
    post(client, path, {**base, "invariant_id": tenant}, 422)
    post(client, path, {**base, "dependent_id": foreign, "status": "confirmed"}, 422)
    assert client.get(f"/api/snapshots/{sid}/trace/{foreign}").status_code == 404
    assert client.get("/api/" + path).json() == []
    assert client.get("/openapi.json").status_code == 200


@pytest.mark.parametrize("pg", ["0001_index"], indirect=True)
def test_upgrade_preserves_populated_milestone_one(pg, tmp_path):
    root = tmp_path / "original"
    commit = fixture_commit(root)
    sid = import_commit(pg, root, commit)
    before = inspect_snapshot(pg, sid)
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True)
    assert import_commit(pg, root, commit) == sid
    assert inspect_snapshot(pg, sid) == before
    with TestClient(create_app(pg), base_url="http://localhost") as client:
        indexed = client.get(f"/api/snapshots/{sid}/components").json()
        assert len({c["component_id"] for c in indexed}) == len(before["entities"])
