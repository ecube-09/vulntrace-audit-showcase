"""Read scan candidates and record human review decisions."""

from typing import Annotated, Literal

from pydantic import Field
from sqlalchemy import Connection

from . import graph
from .investigation import source_url

Cursor = Annotated[int, Field(ge=0, le=2**31 - 1)]
REVIEW_PAGE_SIZE = 100
STATUSES = ("pending", "confirmed", "rejected", "unresolved")


class Decision(graph.Input):
    expected_sequence: Annotated[int, Field(ge=0, lt=2**31 - 1)]
    status: Literal["confirmed", "rejected", "unresolved"]
    actor: graph.Label
    rationale: graph.Note


def cited(row: graph.Row) -> graph.Row:
    return {**row, "source_citation": source_url(row["snapshot_id"], row["path"], row["line_start"])}


def summary(c: Connection, scan_id: int) -> graph.Row:
    counts = dict.fromkeys(STATUSES, 0)
    for row in graph.rows(c, """SELECT status, count(*) AS n FROM reviewed_candidate_findings
            WHERE scan_id=:scan GROUP BY status""", scan=scan_id):
        counts[row["status"]] = row["n"]
    return counts


def guidance(rule: str) -> str:
    return {
        "F821": "Check the name and its imports. Define it before use and test the affected branch.",
        "F823": "Review the variable scope and initialize the local value on each relevant branch.",
        "B006": "Create a fresh mutable value inside the function for each call.",
        "B012": "Move control flow outside finally and test that exceptions still propagate.",
        "S501": "Enable certificate verification and configure the appropriate trust store.",
        "S506": "Use a safe YAML loader and validate the resulting data.",
        "PY-CREDENTIAL-LOG": "Keep the audit event and omit the credential. Test that the account is still recorded and a synthetic credential is absent from the emitted message.",
        "JS-EVAL": "Replace dynamic evaluation with a data parser or explicit operation dispatch.",
        "JS-CLIENT-PASSWORD": "If this script ships to users, the expected password ships with it. Remove it from the client bundle and rotate it if it was real. Verify the submitted password on the server against a server-only password hash, and return protected data only after that check. Keep the password input in the browser; use HTTPS in deployment.",
        "GO-TLS-VERIFY": "Use certificate and hostname verification with the intended trust roots.",
        "CVE-2024-35195": "Review the linked advisory, update the dependency and verify the installed version.",
    }.get(rule, "Check the original diagnostic, review the affected code and add a regression test.")


def export(c: Connection, scan_id: int) -> graph.Row:
    scan = graph.one(c, """SELECT id,snapshot_id,digest,created_at,report - 'findings' AS report
        FROM scans WHERE id=:scan""", scan=scan_id)
    rows = graph.rows(c, """SELECT f.*, r.actor, r.rationale, r.reviewed_at
        FROM reviewed_candidate_findings f LEFT JOIN candidate_reviews r
        ON r.finding_id=f.id AND r.sequence=f.sequence
        WHERE f.scan_id=:scan ORDER BY f.ordinal""", scan=scan_id)
    counts = dict.fromkeys(STATUSES, 0)
    for row in rows:
        counts[row["status"]] += 1
        row["review"] = {key: row.pop(key) for key in
                         ("status", "sequence", "actor", "rationale", "reviewed_at")}
        row["source_citation"] = source_url(scan["snapshot_id"], row["path"], row["line_start"])
        row["suggested_action"] = guidance(row["rule_id"])
    return {"schema": "vulntrace.scan-review.v1", "scan": scan, "review_counts": counts,
            "limitations": "Static observations only. Severity is scanner supplied. Evidence confidence "
                           "is unscored. Skipped files and behavior outside the rules remain unknown.",
            "findings": rows}


def list_for_scan(c: Connection, scan_id: int, after_ordinal: int, limit: int) -> graph.Row:
    graph.one(c, "SELECT id FROM scans WHERE id=:scan", scan=scan_id)
    rows = graph.rows(c, """SELECT f.id,f.scan_id,f.snapshot_id,f.ordinal,f.analyzer,f.analyzer_version,
                   f.rule_id,f.kind,f.message,f.severity,f.path,f.source_sha256,f.line_start,f.column_start,
                   f.line_end,f.column_end,f.fingerprint,f.status,f.sequence,s.git_commit
        FROM reviewed_candidate_findings f JOIN snapshots s ON s.id=f.snapshot_id
        WHERE f.scan_id=:scan AND f.ordinal>:cursor ORDER BY f.ordinal LIMIT :limit""",
        scan=scan_id, cursor=after_ordinal, limit=limit + 1)
    return {"findings": [cited(r) for r in rows[:limit]],
            "next_after_ordinal": rows[limit - 1]["ordinal"] if len(rows) > limit else None}


def read(c: Connection, finding_id: int, after_sequence: int) -> graph.Row:
    finding = graph.one(c, """SELECT f.*,s.git_commit FROM reviewed_candidate_findings f
        JOIN snapshots s ON s.id=f.snapshot_id WHERE f.id=:finding""", finding=finding_id)
    reviews = graph.rows(c, """SELECT * FROM candidate_reviews WHERE finding_id=:finding AND sequence>:cursor
        ORDER BY sequence LIMIT :limit""", finding=finding_id, cursor=after_sequence, limit=REVIEW_PAGE_SIZE + 1)
    page = reviews[:REVIEW_PAGE_SIZE]
    return {"finding": cited(finding), "reviews": page, "suggested_action": guidance(finding["rule_id"]),
            "next_after_sequence": page[-1]["sequence"] if len(reviews) > REVIEW_PAGE_SIZE else None}


def review(c: Connection, finding_id: int, decision: Decision) -> graph.Row:
    graph.one(c, "SELECT id FROM candidate_findings WHERE id=:finding FOR NO KEY UPDATE", finding=finding_id)
    current = graph.one(c, "SELECT status,sequence FROM reviewed_candidate_findings WHERE id=:finding",
                        finding=finding_id)
    if current["sequence"] != decision.expected_sequence or current["status"] == decision.status:
        raise graph.Conflict("Stale or redundant finding review; reload the candidate")
    return graph.one(c, """INSERT INTO candidate_reviews(finding_id,sequence,status,actor,rationale)
        VALUES (:finding,:sequence,:status,:actor,:rationale) RETURNING *""",
        finding=finding_id, sequence=current["sequence"] + 1,
        status=decision.status, actor=decision.actor, rationale=decision.rationale)
