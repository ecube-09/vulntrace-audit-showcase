"""Build and verify two derived snapshots of the pinned status-board fixture."""
import argparse
from io import BytesIO
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZipInfo

from vulntrace import archive, evidence, graph, investigation, verification
from vulntrace.store import database


COMMIT = "8e749488be94d5f2c494c5ae56375dd496174d92"
ACTOR = "status-board-demo-seed"
TEST = '''import logging

from audit import record_sign_in


def test_sign_in_audit(caplog):
    account = "board-demo-user"
    marker = "synthetic-test-marker"
    with caplog.at_level(logging.INFO):
        record_sign_in(account, marker)
    assert any(account in message for message in caplog.messages), "Missing account in audit event"
    assert marker not in caplog.text, "Sign-in credential appeared in the audit log"
'''


def snapshot_pair(db, checkout):
    data = subprocess.check_output(["git", "-C", str(checkout), "archive", "--format=zip", COMMIT])
    with ZipFile(BytesIO(data)) as source:
        files = {item.filename: source.read(item) for item in source.infolist() if not item.is_dir()}
    before = b'logging.info("Board sign-in: username=%s password=%s", username, password)'
    after = b'logging.info("Board sign-in: username=%s", username)'
    if files["audit.py"].count(before) != 1 or "test_sign_in.py" in files:
        raise ValueError("Unexpected status-board fixture contents")
    files["test_sign_in.py"] = TEST.encode()
    ids = []
    for call in (before, after):
        files["audit.py"] = files["audit.py"].replace(before, call)
        stream = BytesIO()
        with ZipFile(stream, "w") as output:
            for name, content in sorted(files.items()):
                output.writestr(ZipInfo(name), content)
        ids.append(archive.import_stream(db, stream, "status-board-audit-demo-v1")["snapshot_id"])
    return ids


def seed_contract(c, sid):
    repo = graph.snapshot(c, sid)["repository_id"]
    key = "signin.audit.privacy"
    defs = [d for d in graph.definitions(c, repo) if d["key"] == key]
    if not defs:
        defs = [graph.create(c, repo, graph.NewInvariant(key=key, category="authentication",
            title="Keep credentials out of sign-in logs", actor=ACTOR,
            description="A sign-in audit event identifies the account and omits the supplied password."))]
    if len(defs) != 1 or defs[0]["actor"] != ACTOR:
        raise ValueError("Demo requirement has been edited; inspect it before rerunning")
    iid = defs[0]["invariant_id"]
    entities = {(e["path"], e["kind"], e["qualified_name"]): e["component_id"]
                for e in graph.components(c, sid)}
    mappings = graph.mappings(c, sid)
    for component in [("audit.py", "function", "record_sign_in"),
                      ("test_sign_in.py", "test_candidate", "test_sign_in_audit")]:
        cid = entities[component]
        existing = [m for m in mappings if m["dependency_id"] == cid and m["invariant_id"] == iid]
        if existing:
            if existing[0]["status"] != "confirmed":
                raise ValueError("Existing demo mapping needs operator review")
            continue
        rationale = "Scripted demo mapping for the pinned status-board audit contract."
        edge = graph.propose(c, sid, graph.Proposal(dependency_id=cid, invariant_id=iid, version=1,
                                                    actor=ACTOR, rationale=rationale))
        graph.review(c, edge["id"], graph.Decision(expected_sequence=0, status="confirmed",
                                                  actor=ACTOR, rationale=rationale))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="Local clone of ecube-09/vulntrace-status-board-demo")
    args = parser.parse_args()
    db = database()
    base, fixed = snapshot_pair(db, args.checkout)
    for sid, origin, expected in [(base, None, "failed"), (fixed, base, "passed")]:
        with db.begin() as c:
            seed_contract(c, sid)
            scan = investigation.scan(c, sid)
        run = verification.verify(db, sid, origin)
        report = run["report"]
        checks = report["checks"]
        print(f"Snapshot {sid}: /scans/{scan['id']} ({len(scan['report']['findings'])} findings)")
        print(f"Run: /api/verification-runs/{run['id']}")
        if (report["blocked"] or len(checks) != 1 or checks[0]["outcome"] != expected
                or not checks[0]["evidence_ids"]):
            raise SystemExit(f"Expected one {expected} audit test; inspect the recorded run.")
        print(f"{expected.upper()}: /evidence/{checks[0]['evidence_ids'][0]}")
        with db.begin() as c:
            assessment = evidence.assess(c, base, sid, report["environment_digest"])
            publication = investigation.publish_report(c, assessment["id"])
        print(f"Published report: /api/reports/{publication['id']}")
        if run["impact_id"]:
            print(f"Fix diff: /changes/{run['impact_id']}")


if __name__ == "__main__":
    main()
