"""Ingest externally executed, single-check Pytest reports and evaluate pinned dependencies."""
from collections import defaultdict
from hashlib import sha256
import json
from typing import Annotated
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring
from pydantic import AwareDatetime, Field, StringConstraints
from sqlalchemy import Connection, text

from . import graph, impact


Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class Environment(graph.Input):
    environment_digest: Digest


class ImportedRun(Environment):
    invariant_id: graph.ID
    version: graph.Version
    test_id: graph.ID
    git_commit: Annotated[str, Field(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")]
    run_id: graph.Label
    actor: graph.Label
    executed_at: AwareDatetime
    exit_code: Annotated[int, Field(ge=0, le=255)]
    report_xml: Annotated[str, StringConstraints(strip_whitespace=False, min_length=1, max_length=262144)]


def diagnostic(report_xml: str) -> str | None:
    """Read the diagnostic from the already validated single-case artifact."""
    case = fromstring(report_xml, forbid_dtd=True).find(".//testcase")
    if case is not None:
        for tag in ("failure", "error", "skipped"):
            node = case.find(tag)
            if node is not None:
                return node.get("message") or node.text or tag
    return None


def junit(run: ImportedRun, test: graph.Row) -> str:
    try:
        root = fromstring(run.report_xml, forbid_dtd=True)
    except (ParseError, DefusedXmlException, ValueError, LookupError) as exc:
        raise graph.Conflict("Invalid or unsafe JUnit XML") from exc
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = root.findall("testsuite")
    else:
        suites = []
    cases = list(root.iter("testcase"))
    if len(suites) != 1 or len(cases) != 1 or cases[0] not in suites[0].findall("testcase"):
        raise graph.Conflict("Supply one JUnit suite containing exactly one executed check")
    case = cases[0]
    if test["path"].endswith(".py"):
        module = test["path"][:-3].replace("/", ".")
        matches = f"{case.get('classname')}.{case.get('name')}" == module + "." + test["qualified_name"]
    else:
        matches = case.get("file") == test["path"] and case.get("name") == test["qualified_name"]
    if not matches:
        raise graph.Conflict("JUnit testcase does not match the selected test occurrence")
    failure = case.find("failure")
    if (suites[0].get("tests") != "1" or case.find("error") is not None or case.find("skipped") is not None
            or any(child.tag not in {"failure", "system-out", "system-err", "properties"} for child in case)
            or any(suites[0].get(k) != "0" for k in ("errors", "skipped"))):
        return "inconclusive"
    if failure is None and run.exit_code == 0 and suites[0].get("failures") == "0":
        return "passed"
    if failure is not None and run.exit_code == 1 and suites[0].get("failures") == "1":
        if not test["path"].endswith(".py"):
            return "failed" if failure.get("type") == "AssertionError" else "inconclusive"
        marker = case.find("./properties/property[@name='vulntrace.call-exception']")
        if marker is not None:
            return "failed" if marker.get("value") == "assertion" else "inconclusive"
        if failure.get("message", "").startswith(("assert ", "AssertionError")):
            return "failed"
    return "inconclusive"


def identity(e: graph.Row) -> impact.Key:
    return (e["path"], e["kind"], e["qualified_name"])


def fingerprint_algorithm(inv: impact.Inventory) -> str:
    indexer = inv.snapshot["index_version"]
    return indexer if indexer.startswith("polyglot-") else impact.FINGERPRINT_ALGORITHM


def signature(inv: impact.Inventory, edge: graph.Row) -> list:
    target = edge["dependent_id"]
    return [list(identity(inv.by_id[edge["dependency_id"]])),
            list(identity(inv.by_id[target])) if target is not None else [edge["invariant_id"], edge["version"]]]


def contract(inv: impact.Inventory, iid: int, version: int) -> graph.Row:
    ids = impact.dependency_ids(inv.edges, iid, version)
    components = []
    for cid in sorted(ids):
        e = inv.by_id[cid]
        components.append({"component_id": cid, "key": list(identity(e)), "fingerprint": e["fingerprint"]})
    edges = [{"mapping_id": e["id"], "sequence": e["sequence"], "link": signature(inv, e)}
             for e in inv.edges if e["dependent_id"] in ids or (e["invariant_id"], e["version"]) == (iid, version)]
    return {"components": components, "edges": edges}


def read(c: Connection, eid: int) -> graph.Row:
    return graph.one(c, """SELECT e.*,s.git_commit FROM evidence e JOIN snapshots s ON s.id=e.snapshot_id
                           WHERE e.id=:e""", e=eid)


def has_implementation(deps: graph.Row, test: graph.Row) -> bool:
    return any(d["key"][1] in {"function", "class", "type", "route"} and
               (d["key"][0], d["key"][2]) != (test["path"], test["qualified_name"])
               for d in deps["components"])


def ingest(c: Connection, sid: int, run: ImportedRun) -> graph.Row:
    snap = graph.snapshot(c, sid)
    if run.git_commit != snap["git_commit"]:
        raise graph.Conflict("Reported commit does not match snapshot")
    params = run.model_dump()
    params.update(sid=sid, repo=snap["repository_id"], request_digest=impact.digest(run.model_dump(mode="json")))
    lookup = """SELECT id,request_digest FROM evidence WHERE repository_id=:repo AND run_id=:run_id
                AND invariant_id=:invariant_id AND version=:version AND test_id=:test_id"""

    def existing() -> graph.Row | None:
        found = graph.rows(c, lookup, **params)
        if found:
            if found[0]["request_digest"] != params["request_digest"]:
                raise graph.Conflict("Run identity already used with different provenance or content")
            return read(c, found[0]["id"])
        return None

    prior = existing()
    if prior:
        return prior
    inv = impact.inventory(c, sid)
    deps = contract(inv, run.invariant_id, run.version)
    test = inv.by_id.get(run.test_id)
    if (test is None or test["kind"] != "test_candidate"
            or not any(d["component_id"] == run.test_id for d in deps["components"])):
        raise graph.Conflict("Test needs a confirmed path to this invariant revision at this snapshot")
    if len(inv.groups[identity(test)]) != 1:
        raise graph.Conflict("JUnit testcase needs an unambiguous indexed test name")
    if not has_implementation(deps, test):
        raise graph.Conflict("Map an implementation dependency before recording evidence")
    deps.update(runtime_inputs=inv.inputs, test_file_digest=inv.files[test["path"]],
                algorithm=fingerprint_algorithm(inv), test_key=list(identity(test)))
    inserted = graph.rows(c, """INSERT INTO evidence(snapshot_id,repository_id,invariant_id,version,test_id,
        run_id,actor,executed_at,environment_digest,outcome,report_xml,report_digest,request_digest,dependencies,
        exit_code) VALUES (:sid,:repo,:invariant_id,:version,:test_id,:run_id,:actor,:executed_at,
        :environment_digest,:outcome,:report_xml,:report_digest,:request_digest,CAST(:deps AS jsonb),:exit_code)
        ON CONFLICT DO NOTHING RETURNING id""", **params, deps=json.dumps(deps), outcome=junit(run, test),
        report_digest=sha256(run.report_xml.encode()).hexdigest())
    if inserted:
        return read(c, inserted[0]["id"])
    prior = existing()
    if prior is None:
        raise graph.Conflict("Concurrent publication; retry import")
    return prior


def validity(row: graph.Row, origin: impact.Inventory, target: impact.Inventory, env: str,
             rejected: list[graph.Row]) -> list[str]:
    """A result remains an observation forever; only its applicability is evaluated."""
    pinned = row["dependencies"]
    reasons = []
    if pinned["algorithm"] != fingerprint_algorithm(target):
        reasons.append("fingerprint algorithm differs")
    if row["environment_digest"] != env:
        reasons.append("runner environment differs")
    rev = row["invariant_id"], row["version"]
    if contract(origin, *rev)["edges"] != pinned["edges"]:
        reasons.append("origin mapping reviews changed")
    for dep in pinned["components"]:
        key = tuple(dep["key"])
        matches = target.groups.get(key, [])
        if (len(matches) != 1 or len(origin.groups.get(key, [])) != 1 or not dep["fingerprint"]
                or key[0] in origin.diagnostics or key[0] in target.diagnostics
                or matches[0]["fingerprint"] != dep["fingerprint"]):
            reasons.append("changed, missing or uncertain: " + ":".join(key))
    if origin.snapshot["id"] != target.snapshot["id"]:
        same_tree = origin.snapshot["git_tree"] == target.snapshot["git_tree"]
        if not same_tree and (pinned["runtime_inputs"] is None or target.inputs is None):
            reasons.append("runtime input inventory unavailable")
        elif not same_tree:
            old, new = pinned["runtime_inputs"], target.inputs
            for path in sorted(old.keys() | new.keys()):
                if old.get(path) != new.get(path) and impact.used_by_test(path, pinned["test_key"][0]):
                    reasons.append("runtime input changed: " + path)
        links = {impact.digest(e["link"]) for e in pinned["edges"]}
        target_links = {impact.digest(e["link"]) for e in contract(target, *rev)["edges"]}
        if target_links - links:
            reasons.append("target declares additional reviewed dependencies")
        if any(impact.digest(signature(target, e)) in links for e in rejected):
            reasons.append("target rejects a captured dependency")
    return reasons


def applicability(c: Connection, eid: int, target: int, env: str) -> graph.Row:
    row = read(c, eid)
    origin = impact.inventory(c, row["snapshot_id"])
    dest = origin if target == row["snapshot_id"] else impact.inventory(c, target)
    impact.same_repository(origin, dest)
    rejected = graph.rows(c, "SELECT * FROM reviewed_mappings WHERE snapshot_id=:s AND status='rejected'", s=target)
    reasons = validity(row, origin, dest, env, rejected)
    return {"evidence_id": eid, "snapshot_id": row["snapshot_id"], "target_id": target,
            "environment_digest": env, "outcome": row["outcome"],
            "validity": "stale" if reasons else "current", "reasons": reasons}


def assess(c: Connection, base: int, target: int, env: str) -> graph.Row:
    origin = impact.inventory(c, base)
    dest = origin if base == target else impact.inventory(c, target)
    impact.same_repository(origin, dest)
    rejected = graph.rows(c, "SELECT * FROM reviewed_mappings WHERE snapshot_id=:s AND status='rejected'", s=target)
    evidence = graph.rows(c, """SELECT id,snapshot_id,invariant_id,version,test_id,outcome,
                          executed_at,dependencies,environment_digest FROM evidence
                          WHERE snapshot_id IN (:b,:t) ORDER BY (snapshot_id=:t) DESC,executed_at DESC,id DESC""",
                          b=base, t=target)
    grouped = defaultdict(list)
    for row in evidence:
        grouped[row["invariant_id"], row["version"]].append(row)
    results = []
    for definition in graph.definitions(c, origin.snapshot["repository_id"]):
        rev = definition["invariant_id"], definition["version"]
        required = set()
        for inv in (origin, dest):
            for cid in impact.dependency_ids(inv.edges, *rev):
                e = inv.by_id[cid]
                if e["kind"] == "test_candidate":
                    required.add(identity(e))
        latest = {}
        for row in grouped[rev]:
            key = tuple(row["dependencies"]["test_key"])
            required.add(key)
            if key not in latest:
                source = dest if row["snapshot_id"] == target else origin
                reasons = validity(row, source, dest, env, rejected)
                state = {"passed": "verified", "failed": "failed", "inconclusive": "inconclusive"}[row["outcome"]]
                latest[key] = {"test": list(key), "evidence_id": row["id"], "snapshot_id": row["snapshot_id"],
                               "basis": "target_run" if row["snapshot_id"] == target else "baseline_run",
                               "state": "stale" if reasons else state, "reasons": reasons}
        checks = [latest.get(key, {"test": list(key), "state": "unverified"}) for key in sorted(required)]
        states = {r["state"] for r in checks}
        state = next((s for s in ("failed", "inconclusive", "stale", "unverified", "verified") if s in states),
                     "unverified")
        results.append({"invariant_id": rev[0], "version": rev[1], "key": definition["key"],
                        "state": state, "checks": checks})
    report = {"algorithm": "reviewed-checks-v1", "environment_digest": env, "base_commit": origin.snapshot["git_commit"],
              "target_commit": dest.snapshot["git_commit"], "invariants": results}
    return impact.publish(c, "assessments", base, target, report)
