"""Static observations and citations over stored snapshot bytes."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sysconfig
from tempfile import TemporaryDirectory
import time
import tokenize
from urllib.parse import urlencode

from sqlalchemy import Connection, text

from . import advisories, graph, impact, languages, log_review


RULES = "F821,F823,B006,B012,S501,S506"
OUTPUT_LIMIT = 4 << 20
SCAN_TIMEOUT = 60


def decode(raw: bytes, path: str) -> str:
    encoding = "utf-8"
    if languages.language(path) == "python":
        encoding, _ = tokenize.detect_encoding(BytesIO(raw).readline)
    return raw.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")


def source_url(sid: int, path: str, line: int) -> str:
    return f"/api/snapshots/{sid}/source?" + urlencode({"path": path, "line": line})


def source(c: Connection, sid: int, path: str, line: int, context: int=2) -> dict:
    row = graph.one(c, """SELECT s.git_commit,f.sha256,b.content FROM source_files f JOIN snapshots s
        ON s.id=f.snapshot_id JOIN source_blobs b USING(sha256) WHERE s.id=:sid AND f.path=:path""",
        sid=sid, path=path)
    try:
        lines = decode(bytes(row["content"]), path).split("\n")
    except (SyntaxError, UnicodeError, LookupError) as exc:
        raise graph.Conflict("Source encoding could not be read") from exc
    if not 1 <= line <= len(lines):
        raise graph.Missing("Line outside this source file")
    start = max(1, line - context)
    window = lines[start-1:line+context]
    return {"snapshot_id": sid, "git_commit": row["git_commit"], "path": path, "sha256": row["sha256"],
            "line": line, "start_line": start, "lines": [s[:2000] for s in window],
            "total_lines":len(lines),"truncated":any(len(s)>2000 for s in window),
            "citation": source_url(sid, path, line)}


def diagnostics(folder: Path) -> list:
    binary = Path(sysconfig.get_path("scripts")) / ("ruff.exe" if os.name == "nt" else "ruff")
    command = [str(binary), "check", "--isolated", "--no-cache", "--ignore-noqa", "--no-respect-gitignore",
               "--target-version=py312", "--select", RULES, "--output-format=json-lines", "."]
    env = {"PATH": os.defpath, "RAYON_NUM_THREADS": "2"}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    with subprocess.Popen(command, cwd=folder, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        # Windows select() accepts sockets only. Drain the pipe while the main
        # thread enforces one deadline for both the read and process exit.
        with ThreadPoolExecutor(max_workers=1) as reader:
            try:
                deadline = time.monotonic() + SCAN_TIMEOUT
                output = reader.submit(proc.stdout.read, OUTPUT_LIMIT + 1)
                data = output.result(timeout=max(0, deadline - time.monotonic()))
                if len(data) > OUTPUT_LIMIT:
                    raise graph.Conflict("Scan exceeded the 4 MiB diagnostic limit")
                if proc.wait(timeout=max(0, deadline - time.monotonic())) not in (0, 1):
                    raise graph.Conflict("Scanner did not complete")
            except (TimeoutError, subprocess.TimeoutExpired) as exc:
                raise graph.Conflict("Scan exceeded 60 seconds") from exc
            finally:
                # Terminate before the executor joins a potentially blocked reader.
                if proc.poll() is None:
                    proc.kill()
    return [json.loads(line) for line in data.splitlines()]


def scan(c: Connection, sid: int) -> dict:
    snap = graph.snapshot(c, sid)
    files = graph.rows(c, """SELECT path,sha256,content FROM source_files LEFT JOIN source_blobs
                          USING(sha256) WHERE snapshot_id=:s ORDER BY path""", s=sid)
    names, skipped = {}, []
    coverage = Counter()
    observations = []
    with TemporaryDirectory(prefix="vt-scan-") as temp:
        folder = Path(temp)
        for i, f in enumerate(files):
            try:
                if f["content"] is None:
                    raise ValueError("Unavailable blob")
                lang = languages.language(f["path"])
                raw = bytes(f["content"])
                if lang in languages.GRAMMARS:
                    root = languages.syntax(lang, raw)
                    for finding in languages.diagnostics(lang, root, f["path"]):
                        finding.update(path=f["path"], sha256=f["sha256"],
                                       citation=source_url(sid, f["path"], finding["line"]))
                        observations.append((finding, {}))
                        if len(observations) > 10000:
                            raise graph.Conflict("Scan exceeded the 10000 finding limit")
                    coverage[lang] += 1
                    continue
                if lang != "python":
                    raise ValueError("Unsupported language")
                body = decode(raw, f["path"])
            except graph.Conflict:
                raise
            except (ValueError, SyntaxError, LookupError):
                skipped.append(f["path"])
                continue
            # Never materialize a repository path or its config on the host.
            name = f"module{i}.py"
            (folder / name).write_text(body, encoding="utf-8")
            names[name] = f
            coverage["python"] += 1
            for finding in log_review.matches(body):
                finding.update(path=f["path"], sha256=f["sha256"],
                               citation=source_url(sid, f["path"], finding["line"]))
                observations.append((finding, {}))
                if len(observations) > 10000:
                    raise graph.Conflict("Scan exceeded the 10000 finding limit")
            advisory = advisories.match(f["path"], body)
            if advisory:
                finding = {**advisory, "path": f["path"], "sha256": f["sha256"],
                           "citation": source_url(sid, f["path"], advisory["line"])}
                observations.append((finding, {}))
        for d in diagnostics(folder) if names else []:
            f = names[Path(d["filename"]).name]
            line = d["location"]["row"]
            finding = {"rule": d["code"], "message": d["message"], "path": f["path"],
                       "sha256": f["sha256"], "line": line, "column": d["location"]["column"],
                       "citation": source_url(sid, f["path"], line)}
            end = d.get("end_location") or {}
            observations.append((finding, {"severity": d.get("severity"), "line_end": end.get("row"),
                                           "column_end": end.get("column"), "raw_format": "ruff-json-lines",
                                           "raw": {**d, "filename": f["path"]}}))
    observations.sort(key=lambda pair: (pair[0]["path"], pair[0]["line"], pair[0]["column"], pair[0]["rule"]))
    report = {"scanner": "vulntrace-review", "version": version("ruff"), "profile": "python-review-v3",
               "advisories": [advisories.REQUESTS_TLS],
              "rules": [*RULES.split(","), log_review.RULE], "git_commit": snap["git_commit"], "scanned_files": len(names),
              "skipped_files": skipped, "findings": [finding for finding, _ in observations]}
    if any(languages.language(f["path"]) in languages.GRAMMARS for f in files):
        report.update(profile="multi-review-v3",
                      version=f"3:ruff{version('ruff')}:ts{languages.GRAMMAR_VERSION}",
                      scanned_files=sum(coverage.values()), languages=dict(coverage),
                      rules=[*report["rules"], "JS-EVAL", languages.CLIENT_PASSWORD, "GO-TLS-VERIFY"])
    for finding in report["findings"]:
        if "analyzer" not in finding:
            advisory = finding.get("kind") == "advisory_version_match"
            finding.update(analyzer="vulntrace-advisory" if advisory else "ruff",
                           analyzer_version="python-review-v2" if advisory else version("ruff"), language="python")
    return save_scan(c, sid, report, [detail for _, detail in observations])


def save_scan(c, sid, report, details):
    params = {"s": sid, "d": impact.digest(report), "r": json.dumps(report)}
    inserted = graph.rows(c, """INSERT INTO scans(snapshot_id,digest,report) VALUES(:s,:d,CAST(:r AS jsonb))
                            ON CONFLICT DO NOTHING RETURNING *""", **params)
    saved = inserted[0] if inserted else graph.one(c, "SELECT * FROM scans WHERE snapshot_id=:s AND digest=:d", **params)
    if report["findings"]:
        # The guard also fills in a scan saved by an older writer during an upgrade.
        c.execute(text("""SELECT vt_publish_scan_findings(:scan, CAST(:details AS jsonb))
            WHERE NOT EXISTS (SELECT 1 FROM candidate_findings WHERE scan_id=:scan)"""),
            {"scan": saved["id"], "details": json.dumps(details)})
    return saved


def publish_report(c: Connection, aid: int) -> dict:
    assessment = graph.one(c, "SELECT * FROM assessments WHERE id=:id", id=aid)
    sid = assessment["target_id"]
    states = assessment["report"]["invariants"]
    scans = graph.rows(c, """SELECT id,report->>'version' AS version,
        jsonb_array_length(report->'findings') AS findings, report->'skipped_files' AS skipped_files
        FROM scans WHERE snapshot_id=:s ORDER BY id""", s=sid)
    for item in scans:
        item["citation"] = f"/api/scans/{item['id']}"
    observations = []
    ids = sorted({v["evidence_id"] for r in states for v in r["checks"] if "evidence_id" in v})
    if ids:
        observations = graph.rows(c, """SELECT id,snapshot_id,run_id,outcome,report_digest FROM evidence
                                  WHERE id=ANY(:ids) ORDER BY id""", ids=ids)
    for item in observations:
        item["citation"] = f"/api/evidence/{item['id']}"
    runs = graph.rows(c, """SELECT v.id::text AS id,v.impact_id FROM verification_runs v
        LEFT JOIN impact_reports i ON i.id=v.impact_id WHERE v.target_id=:t
        AND (v.impact_id IS NULL OR i.base_id=:b) ORDER BY v.created_at,v.id""", t=sid, b=assessment["base_id"])
    for run in runs:
        run["citation"] = f"/api/verification-runs/{run['id']}"
        if run["impact_id"] is not None:
            run["impact_citation"] = f"/api/impact/{run['impact_id']}"
    report = {"schema_version": 1, "base_id": assessment["base_id"], "target_id": sid,
              **assessment["report"], "counts": dict(Counter(r["state"] for r in states)),
              "assessment_citation": f"/api/assessments/{aid}", "test_evidence": observations,
              "static_scans": scans, "related_runs_at_publication": runs, "archive_inputs": graph.rows(c,
                  "SELECT archive_sha256,collection FROM archive_imports WHERE snapshot_id=:s ORDER BY archive_sha256",
                  s=sid)}
    params = {"a": aid, "d": impact.digest(report), "r": json.dumps(report)}
    c.execute(text("""INSERT INTO assurance_reports(assessment_id,digest,report)
                   VALUES(:a,:d,CAST(:r AS jsonb)) ON CONFLICT DO NOTHING"""), params)
    return graph.one(c, "SELECT * FROM assurance_reports WHERE assessment_id=:a AND digest=:d", **params)
