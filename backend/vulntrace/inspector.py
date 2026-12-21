"""Server-rendered inspector. Stored source and operator text are escaped by Jinja."""
from pathlib import Path
from urllib.parse import urlencode

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import Connection

from . import graph


templates = Environment(loader=FileSystemLoader(Path(__file__).with_name("templates")),
                        autoescape=select_autoescape(["html"]))
templates.filters["basename"] = lambda s: Path(s).name
templates.globals["query"] = urlencode


def render(name: str, **context) -> str:
    return templates.get_template(name + ".html").render(view=name, **context)


def home(c: Connection) -> str:
    snapshots = graph.snapshots(c)[::-1]
    counts = graph.one(c, """SELECT (SELECT count(*) FROM repositories) AS repositories,
                          (SELECT count(*) FROM scans) AS scans, (SELECT count(*) FROM evidence) AS evidence""")
    return render("home", title="Snapshot register", snapshots=snapshots, counts=counts)


def show(c: Connection, sid: int, q: str, page: int) -> str:
    snap = graph.snapshot(c, sid)
    repo = graph.one(c, "SELECT path FROM repositories WHERE id=:r", r=snap["repository_id"])
    defs = graph.definitions(c, snap["repository_id"])
    components = graph.components(c, sid)
    ids = {e["component_id"]: e for e in components}
    matches = [e for e in components if q.casefold() in (e["path"]+" "+e["qualified_name"]).casefold()]
    return render("snapshot", title=f"Snapshot {sid}", snap=snap, repo=repo, definitions=defs,
                  components=matches[(page-1)*50:page*50], total=len(matches), q=q, page=page, ids=ids,
                  names={(d["invariant_id"],d["version"]):d["key"] for d in defs}, mappings=graph.mappings(c,sid),
                  scans=graph.rows(c, "SELECT id,report->>'scanner' AS scanner FROM scans WHERE snapshot_id=:s ORDER BY id DESC", s=sid),
                  origin=graph.rows(c, "SELECT collection FROM archive_imports WHERE snapshot_id=:s LIMIT 1", s=sid),
                  runs=graph.rows(c, """SELECT id,report->>'environment_digest' AS env FROM verification_runs
                      WHERE target_id=:s ORDER BY created_at DESC""", s=sid),
                  bases=graph.rows(c, "SELECT id,git_commit FROM snapshots WHERE repository_id=:r ORDER BY id DESC", r=snap["repository_id"]),
                  assessments=graph.rows(c, "SELECT id FROM assessments WHERE target_id=:s ORDER BY id DESC", s=sid))


def witness(c: Connection, sid: int, cid: int) -> str:
    result = graph.trace(c, sid, cid)
    entities = {e["component_id"]: e for e in graph.components(c,sid)}
    edges = {m["id"]: m for m in graph.mappings(c,sid)}
    return render("trace", title="Dependency trace", sid=sid, result=result, start=entities[cid],
                  ids=entities, edges=edges)


def reports(c: Connection) -> str:
    rows = graph.rows(c, """SELECT r.id,r.created_at,a.base_id,a.target_id,r.report->'counts' AS counts
                          FROM assurance_reports r JOIN assessments a ON a.id=r.assessment_id ORDER BY r.id DESC""")
    return render("reports", title="Assurance reports", reports=rows)
