"""Local operator API. Start with: uvicorn vulntrace.api:app --host 127.0.0.1"""
from collections.abc import Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryFile
from http.client import HTTPException as HTTPClientError
import os
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import Connection, Engine
from sqlalchemy.exc import OperationalError
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.concurrency import run_in_threadpool

from . import (
    annotations, archive, evidence, findings, graph, impact, inspector, investigation, model_review, revision_diff, structure, workspace,
)
from . import review_assistant
from .store import database, import_commit
from .languages import language
from .repository import IndexErrorDetail, commit_summary
from .web_verification import router as runner_router


def connection(request: Request) -> Iterator[Connection]:
    with request.app.state.db.connect() as c:
        if request.method == "GET":
            c.execution_options(isolation_level="REPEATABLE READ")
        with c.begin():
            yield c


DB = Annotated[Connection, Depends(connection, scope="function")]


def consistent_write(request: Request) -> Iterator[Connection]:
    try:
        with request.app.state.db.connect().execution_options(isolation_level="REPEATABLE READ") as c:
            with c.begin():
                yield c
    except OperationalError as exc:
        if getattr(exc.orig, "sqlstate", None) == "40001":
            raise graph.Conflict("Concurrent write; retry this request") from exc
        raise


WriteDB = Annotated[Connection, Depends(consistent_write, scope="function")]


def create_app(engine: Engine | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.db = database() if engine is None else engine
        try:
            yield
        finally:
            if engine is None:
                app.state.db.dispose()

    app = FastAPI(title="VulnTrace · reviewed assurance graph", lifespan=lifespan)
    app.include_router(runner_router)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.mount("/static", StaticFiles(directory=Path(__file__).with_name("static")), name="static")

    @app.exception_handler(graph.Missing)
    async def missing(_: Request, exc: graph.Missing):
        return JSONResponse({"detail": str(exc)}, status_code=404)

    @app.exception_handler(graph.Conflict)
    async def conflict(_: Request, exc: graph.Conflict):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.get("/", response_class=HTMLResponse)
    def review_home(c: DB):
        recent = graph.rows(c, """SELECT id,report->>'scanner' AS scanner,
            jsonb_array_length(report->'findings') AS findings, created_at FROM scans ORDER BY id DESC LIMIT 6""")
        return inspector.render("intake", title="Review code", route="/", review_start=True, recent=recent)

    def review_redirect():
        return RedirectResponse("/")

    for path in ("/overview", "/comparisons", "/graph", "/requirements", "/verification", "/search"):
        app.add_api_route(path, review_redirect, include_in_schema=False)

    @app.get("/history", response_class=HTMLResponse)
    def scan_history(c: DB, page: graph.ID = 1):
        rows = graph.rows(c, """SELECT id, snapshot_id, report->>'scanner' AS scanner,
            jsonb_array_length(report->'findings') AS findings FROM scans
            ORDER BY id DESC LIMIT 51 OFFSET :offset""", offset=(page-1)*50)
        return inspector.render("browse", title="Scan history", route="/history",
                                rows=rows[:50], more=len(rows)>50, page=page)

    @app.get("/repositories", response_class=HTMLResponse)
    def source_library(c: DB, sid: graph.ID | None = None):
        if sid is not None:
            return RedirectResponse(f"/inspect/{sid}")
        return inspector.render("browse", title="Source library", route="/repositories",
                                rows=graph.snapshots(c)[::-1])

    @app.get("/api/workspace/snapshots")
    def inventory(c: DB):
        return workspace.inventory(c)

    @app.get("/api/workspace/overview")
    def overview(c: DB):
        return workspace.overview(c)

    @app.get("/api/workspace/history")
    def activity(c: DB, kind: str = "", page: Annotated[int, Query(ge=1, le=1000000)] = 1):
        return workspace.history(c, kind, page)

    @app.get("/api/workspace/search")
    def search(c: DB, q: Annotated[str, Query(max_length=160)] = ""):
        return workspace.search(c, q)

    @app.get("/api/snapshots/{sid}/files")
    def files(c: DB, sid: graph.ID):
        graph.snapshot(c, sid)
        records = graph.rows(c, "SELECT path,sha256,diagnostics FROM source_files WHERE snapshot_id=:s ORDER BY path", s=sid)
        return [{**row, "language": language(row["path"])} for row in records]

    @app.get("/api/snapshots/{sid}/commit")
    def metadata(sid:graph.ID,c:DB):
        row = graph.one(c,"""SELECT git_commit,git_tree,path FROM snapshots s JOIN repositories r
            ON r.id=s.repository_id WHERE s.id=:s""",s=sid)
        try:
            return commit_summary(Path(row["path"]),row["git_commit"],row["git_tree"])
        except (IndexErrorDetail,OSError) as exc:
            raise graph.Conflict("Commit metadata unavailable locally; the stored snapshot remains readable") from exc

    @app.get("/api/snapshots/{sid}/structure")
    def architecture(sid: graph.ID, c: DB):
        return structure.read(c, sid)

    @app.get("/inspect/{sid}", response_class=HTMLResponse)
    def inspect(sid: graph.ID, c: DB, q: str = "", page: graph.ID = 1):
        graph.snapshot(c, sid)
        rows = graph.rows(c, """SELECT path FROM source_files WHERE snapshot_id=:sid
            AND strpos(lower(path), lower(:q))>0 ORDER BY path LIMIT 51 OFFSET :offset""",
            sid=sid, q=q, offset=(page-1)*50)
        return inspector.render("browse", title=f"Source files · snapshot {sid}", route="/repositories",
                                sid=sid, q=q, rows=rows[:50], more=len(rows)>50, page=page)

    @app.get("/inspect/{sid}/trace/{cid}", response_class=HTMLResponse)
    def witness(sid: graph.ID, cid: graph.ID, c: DB):
        return RedirectResponse(f"/inspect/{sid}")

    @app.get("/api/snapshots")
    def snapshots(c: DB):
        return graph.snapshots(c)

    @app.get("/api/snapshots/{sid}/components")
    def components(sid: graph.ID, c: DB):
        graph.snapshot(c, sid)
        return graph.components(c, sid)

    @app.get("/api/repositories/{rid}/invariants")
    def definitions(rid: graph.ID, c: DB):
        return graph.definitions(c, rid)

    @app.post("/api/repositories/{rid}/invariants", status_code=201)
    def create(rid: graph.ID, data: graph.NewInvariant, c: DB):
        return graph.create(c, rid, data)

    @app.post("/api/invariants/{iid}/versions", status_code=201)
    def revise(iid: graph.ID, data: graph.Revision, c: DB):
        return graph.revise(c, iid, data)

    @app.get("/api/snapshots/{sid}/mappings")
    def mappings(sid: graph.ID, c: DB):
        graph.snapshot(c, sid)
        return graph.mappings(c, sid)

    @app.post("/api/snapshots/{sid}/mappings", status_code=201)
    def propose(sid: graph.ID, data: graph.Proposal, c: DB):
        return graph.propose(c, sid, data)

    @app.get("/api/mappings/{mid}")
    def history(mid: graph.ID, c: DB):
        return graph.history(c, mid)

    @app.post("/api/mappings/{mid}/reviews", status_code=201)
    def review(mid: graph.ID, data: graph.Decision, c: DB):
        return graph.review(c, mid, data)

    @app.get("/api/snapshots/{sid}/trace/{cid}")
    def trace(sid: graph.ID, cid: graph.ID, c: DB) -> graph.Trace:
        return graph.trace(c, sid, cid)

    @app.post("/api/snapshots/{base}/impact/{target}")
    def compare(base: graph.ID, target: graph.ID, c: WriteDB):
        return impact.record(c, base, target)

    @app.get("/api/impact/{report_id}")
    def report(report_id: graph.ID, c: DB):
        return graph.one(c, "SELECT * FROM impact_reports WHERE id=:id", id=report_id)

    @app.get("/api/impact/{report_id}/diff")
    def diff(report_id: graph.ID, path: str, c: DB):
        return revision_diff.read(c, report_id, path)

    @app.get("/api/impact/{report_id}/structure")
    def architecture_changes(report_id: graph.ID,c: DB, change: str="",relation: str="",
                             q: Annotated[str,Query(max_length=160)]="",page: graph.ID=1):
        return structure.compare(c,report_id,change,relation,q,page)

    @app.get("/api/impact/{report_id}/notes")
    def notes(report_id: graph.ID, c: DB):
        return annotations.notes(c, report_id)

    @app.get("/api/impact/{report_id}/export")
    def export_investigation(report_id: graph.ID, c: DB):
        comparison = graph.one(c, "SELECT * FROM impact_reports WHERE id=:i", i=report_id)
        revisions = {}
        for side in ("base","target"):
            sid = comparison[f"{side}_id"]
            revisions[side] = {
                "snapshot_id":sid, "commit":comparison["report"][f"{side}_commit"],
                "observations":graph.rows(c, """SELECT id,invariant_id,version,test_id,executed_at,
                    outcome,environment_digest,report_digest FROM evidence WHERE snapshot_id=:s ORDER BY id""",s=sid),
                "static_scans":graph.rows(c,"SELECT id,digest,created_at FROM scans WHERE snapshot_id=:s ORDER BY id",s=sid),
            }
        return {"schema_version":1,"exported_at":graph.one(c,"SELECT now() AS at")["at"],
                "comparison":comparison,"reviewer_notes":annotations.notes(c,report_id),"revisions":revisions,
                "published_reports":graph.rows(c, """SELECT r.id,r.digest,r.created_at FROM assurance_reports r
                    JOIN assessments a ON a.id=r.assessment_id WHERE a.base_id=:b AND a.target_id=:t ORDER BY r.id""",
                    b=comparison["base_id"],t=comparison["target_id"])}

    @app.post("/api/impact/{report_id}/notes", status_code=201)
    def add_note(report_id: graph.ID, data: annotations.Note, c: DB):
        return annotations.add(c, report_id, data)

    @app.post("/api/snapshots/{sid}/evidence")
    def import_result(sid: graph.ID, data: evidence.ImportedRun, c: WriteDB):
        return evidence.ingest(c, sid, data)

    @app.get("/api/evidence/{eid}")
    def observation(eid: graph.ID, c: DB):
        return evidence.read(c, eid)

    @app.get("/api/evidence/{eid}/validity/{target}")
    def validity(eid: graph.ID, target: graph.ID, environment_digest: evidence.Digest, c: DB):
        return evidence.applicability(c, eid, target, environment_digest)

    @app.post("/api/snapshots/{base}/assess/{target}")
    def assess(base: graph.ID, target: graph.ID, data: evidence.Environment, c: WriteDB):
        return evidence.assess(c, base, target, data.environment_digest)

    @app.get("/api/assessments/{aid}")
    def assessment(aid: graph.ID, c: DB):
        return graph.one(c, "SELECT * FROM assessments WHERE id=:id", id=aid)

    @app.get("/api/snapshots/{sid}/history")
    def published_history(sid: graph.ID, c: DB):
        graph.snapshot(c, sid)
        return {
            "scans": graph.rows(c, "SELECT id,digest,created_at FROM scans WHERE snapshot_id=:s ORDER BY id", s=sid),
            "reports": graph.rows(c, """SELECT r.id,r.assessment_id,r.created_at FROM assurance_reports r
                                 JOIN assessments a ON a.id=r.assessment_id WHERE a.target_id=:s ORDER BY r.id""", s=sid),
            "verification_runs": graph.rows(c, """SELECT id,target_id,impact_id,created_at FROM verification_runs
                                           WHERE target_id=:s ORDER BY created_at,id""", s=sid),
            "evidence": graph.rows(c, """SELECT id,invariant_id,version,test_id,run_id,executed_at,outcome
                                  FROM evidence WHERE snapshot_id=:s ORDER BY id""", s=sid),
            "impact": graph.rows(c, """SELECT id,base_id,target_id,created_at FROM impact_reports
                                WHERE base_id=:s OR target_id=:s ORDER BY id""", s=sid),
            "assessments": graph.rows(c, """SELECT id,base_id,target_id,created_at FROM assessments
                                     WHERE base_id=:s OR target_id=:s ORDER BY id""", s=sid),
        }

    @app.get("/api/verification-runs/{run_id}")
    def verification_run(run_id: UUID, c: DB):
        return graph.one(c, "SELECT * FROM verification_runs WHERE id=:id", id=run_id)

    @app.get("/evidence/{eid}", response_class=HTMLResponse)
    def evidence_view(eid: graph.ID, c: DB):
        record = evidence.read(c, eid)
        requirement = graph.one(c, """SELECT title,description FROM invariant_versions
            WHERE invariant_id=:iid AND version=:version""", iid=record["invariant_id"], version=record["version"])
        return inspector.render("evidence", title=f"Test evidence {eid}", record=record,
                                requirement=requirement, diagnostic=evidence.diagnostic(record["report_xml"]))

    @app.get("/changes/{impact_id}", response_class=HTMLResponse)
    def change_view(impact_id: graph.ID, c: DB, path: str | None = None):
        change = graph.one(c, """SELECT id,base_id,target_id,report->'changed_files' AS paths
            FROM impact_reports WHERE id=:id""", id=impact_id)
        if path is None and len(change["paths"]) == 1:
            path = change["paths"][0]
        diff = revision_diff.read(c, impact_id, path) if path is not None else None
        return inspector.render("changes", title=f"Source changes {impact_id}", change=change, diff=diff)

    @app.get("/api/snapshots/{sid}/source")
    def source(sid: graph.ID, path: str, line: graph.ID, c: DB, context: Annotated[int,Query(ge=0,le=25)]=2):
        return investigation.source(c, sid, path, line, context)

    @app.get("/inspect/{sid}/source", response_class=HTMLResponse)
    def source_view(sid: graph.ID, path: str, line: graph.ID, c: DB):
        return inspector.render("source", title="Source citation", excerpt=investigation.source(c, sid, path, line))

    @app.post("/api/snapshots/{sid}/scans")
    def scan(sid: graph.ID, c: WriteDB):
        return investigation.scan(c, sid)

    @app.post("/api/scans/{scan_id}/model-review", status_code=201)
    def run_model_review(scan_id: graph.ID, request: Request):
        if request.headers.get("origin") != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "Model review requires a same-origin request.")
        if not model_review.busy.acquire(blocking=False):
            raise HTTPException(409, "A model review is already running. Retry after it finishes.")
        try:
            saved = model_review.review(request.app.state.db, scan_id)
            return {"id": saved["id"]}
        except model_review.ModelUnavailable as exc:
            raise HTTPException(503, str(exc)) from exc
        finally:
            model_review.busy.release()

    @app.get("/api/scans/{scan_id}")
    def scan_record(scan_id: graph.ID, c: DB):
        return graph.one(c, "SELECT * FROM scans WHERE id=:id", id=scan_id)

    @app.get("/api/scans/{scan_id}/export")
    def export_scan(scan_id: graph.ID, c: DB):
        from fastapi.encoders import jsonable_encoder

        return JSONResponse(jsonable_encoder(findings.export(c, scan_id)), headers={
            "Content-Disposition": f'attachment; filename="vulntrace-scan-{scan_id}.json"',
            "Cache-Control": "no-store",
        })

    @app.get("/api/scans/{scan_id}/findings")
    def scan_findings(scan_id: graph.ID, c: DB, after_ordinal: findings.Cursor = 0,
                      limit: Annotated[int, Query(ge=1, le=100)] = 50):
        return findings.list_for_scan(c, scan_id, after_ordinal, limit)

    @app.get("/api/findings/{finding_id}")
    def finding_record(finding_id: graph.ID, c: DB, after_sequence: findings.Cursor = 0):
        return findings.read(c, finding_id, after_sequence)

    @app.post("/api/findings/{finding_id}/brief")
    def review_brief(finding_id: graph.ID, data: review_assistant.Question, request: Request):
        with request.app.state.db.connect() as c:
            record = graph.one(c, """SELECT f.id,f.scan_id,f.snapshot_id,f.status,f.sequence,f.severity,
                f.path,f.line_start,f.source_sha256,s.git_commit,f.analyzer,f.analyzer_version,
                f.rule_id,f.fingerprint FROM reviewed_candidate_findings f
                JOIN snapshots s ON s.id=f.snapshot_id WHERE f.id=:id""",
                id=finding_id)
        return JSONResponse(review_assistant.answer(data.question, findings.cited(record)),
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/findings/{finding_id}/reviews", status_code=201)
    def review_finding(finding_id: graph.ID, data: findings.Decision, c: DB):
        return findings.review(c, finding_id, data)

    @app.post("/api/assessments/{aid}/reports")
    def publish(aid: graph.ID, c: WriteDB):
        return investigation.publish_report(c, aid)

    @app.get("/api/reports/{rid}")
    def saved_report(rid: graph.ID, c: DB):
        return graph.one(c, "SELECT * FROM assurance_reports WHERE id=:id", id=rid)

    @app.get("/intake", response_class=HTMLResponse)
    def intake():
        return review_redirect()

    @app.post("/api/workspace/import-git",status_code=201)
    def local_import(data:dict[str,str],request:Request):
        allowed = os.getenv("VULNTRACE_GIT_ROOT")
        if not allowed or request.headers.get("origin")!=str(request.base_url).rstrip("/"):
            raise HTTPException(403,"Local Git intake requires a configured root and same-origin request")
        relative = Path(data.get("path",""))
        if set(data)!={"path","commit"} or relative.is_absolute() or ".." in relative.parts:
            raise HTTPException(422,"Provide a relative repository path and a full lowercase commit ID")
        try:
            root = Path(allowed).expanduser().resolve(strict=True)
            repo = (root/relative).resolve(strict=True)
            if not repo.is_relative_to(root):
                raise HTTPException(403,"Repository is outside the configured Git root")
            sid = import_commit(request.app.state.db,repo,data["commit"])
        except (IndexErrorDetail,OSError,RuntimeError) as exc:
            raise HTTPException(422,"Repository or commit unavailable, or index limits exceeded") from exc
        return {"snapshot_id":sid}

    @app.post("/api/github", status_code=201)
    def github_import(request: Request, url: Annotated[str, Query(max_length=220)]):
        if request.headers.get("origin") != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "Repository import requires a same-origin request.")
        try:
            return archive.import_github(request.app.state.db, url)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except (OSError, HTTPClientError) as exc:
            raise HTTPException(502, "GitHub download failed. Retry or upload a ZIP.") from exc

    @app.post("/api/archives/{collection}", status_code=201)
    async def zip_upload(collection: str, request: Request):
        if request.headers.get("content-type") != "application/zip":
            raise HTTPException(415, "Send the ZIP as application/zip")
        try:
            with TemporaryFile() as stream:
                async for chunk in request.stream():
                    await run_in_threadpool(stream.write, chunk)
                return await run_in_threadpool(archive.import_stream, request.app.state.db, stream, collection)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/reports", response_class=HTMLResponse)
    def reports(c: DB):
        return RedirectResponse("/history")

    @app.get("/reports/{rid}", response_class=HTMLResponse)
    def report_view(rid: graph.ID, c: DB):
        return RedirectResponse("/history")

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    def scan_view(scan_id: graph.ID, c: DB, page: graph.ID = 1):
        size = 50
        saved = graph.one(c, """SELECT id,snapshot_id,report - 'findings' AS report,
            jsonb_array_length(report->'findings') AS total FROM scans WHERE id=:id""", id=scan_id)
        candidates = findings.list_for_scan(c, scan_id, (page - 1) * size, size)
        runs = graph.rows(c, """SELECT id,impact_id,report FROM verification_runs
            WHERE target_id=:sid ORDER BY created_at DESC,id DESC LIMIT 1""", sid=saved["snapshot_id"])
        return inspector.render("scan", title=f"Static scan {scan_id}", saved=saved, page=page,
                                candidates=candidates, counts=findings.summary(c, scan_id),
                                latest_run=next(iter(runs), None))

    @app.get("/findings/{finding_id}", response_class=HTMLResponse)
    def finding_view(finding_id: graph.ID, c: DB, after_sequence: findings.Cursor = 0):
        return inspector.render("finding", title=f"Finding {finding_id}",
                                **findings.read(c, finding_id, after_sequence),
                                after_sequence=after_sequence, review_size=findings.REVIEW_PAGE_SIZE)

    return app


app = create_app()
