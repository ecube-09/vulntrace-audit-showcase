"""Scan and verify the two published revisions of this repository's status board."""
from pathlib import Path

from vulntrace import evidence, graph, investigation, verification
from vulntrace.store import database, import_commit


ORIGINAL = "ad63179a8a6c7bb0e726069187cb40fde3fca951"
FIXED = "90207487563f37ae6546bc1c9f22aa555391b90e"
ACTOR = "status-board-demo-seed"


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
    db = database()
    checkout = Path(__file__).resolve().parents[1]
    base = import_commit(db, checkout, ORIGINAL)
    fixed = import_commit(db, checkout, FIXED)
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
