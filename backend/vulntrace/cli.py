import argparse
import json
from pathlib import Path
import sys

from sqlalchemy.exc import SQLAlchemyError

from . import archive, graph, investigation, sandbox, verification
from .store import database, import_commit, inspect_snapshot


def main() -> int:
    parser = argparse.ArgumentParser(prog="vulntrace")
    sub = parser.add_subparsers(dest="action", required=True)
    ingest = sub.add_parser("import", help="Index an explicit local Git commit")
    ingest.add_argument("repository", type=Path)
    ingest.add_argument("commit")
    view = sub.add_parser("inspect", help="Read a stored snapshot index as JSON")
    view.add_argument("snapshot_id", type=int)
    zipped = sub.add_parser("import-zip", help="Index a bounded ZIP as a synthetic commit")
    zipped.add_argument("archive", type=Path)
    zipped.add_argument("--collection", required=True, help="Use the same name for versions of one project")
    scan = sub.add_parser("scan", help="Run language-specific static checks against stored source")
    scan.add_argument("snapshot_id", type=int)
    report = sub.add_parser("report", help="Publish a cited report for a saved assessment")
    report.add_argument("assessment_id", type=int)
    check = sub.add_parser("verify", help="Run reviewed target tests in offline Docker containers")
    check.add_argument("target", type=int, help="Imported target snapshot ID")
    check.add_argument("--base", type=int, help="Run only tests for affected invariant revisions")
    check.add_argument("--image", default=sandbox.IMAGE, help="Locally built trusted runner image")
    check.add_argument("--timeout", type=int, default=30, help="Seconds per check (1–120)")
    args = parser.parse_args()
    try:
        db = database()
        if args.action == "import":
            result = {"snapshot_id": import_commit(db, args.repository, args.commit)}
        elif args.action == "verify":
            result = verification.verify(db, args.target, args.base, image=args.image, timeout=args.timeout)
        elif args.action == "import-zip":
            result = archive.import_zip(db, args.archive, args.collection)
        elif args.action in {"scan", "report"}:
            with db.execution_options(isolation_level="REPEATABLE READ").begin() as c:
                result = (investigation.scan(c, args.snapshot_id) if args.action == "scan" else
                          investigation.publish_report(c, args.assessment_id))
        else:
            result = inspect_snapshot(db, args.snapshot_id)
        print(json.dumps(result, default=str))
        if args.action == "verify":
            checks = result["report"]["checks"]
            if result["report"]["blocked"] or any(t["outcome"] not in {"passed", "failed"} for t in checks):
                return 2
            if any(t["outcome"] == "failed" for t in checks):
                return 1
        return 0
    except (OSError, ValueError, graph.Missing, SQLAlchemyError) as exc:
        # Database exceptions may contain source data, SQL or credentials.
        message = ("Database operation failed; check the connection, migration and input data"
                   if isinstance(exc, SQLAlchemyError) else str(exc))
        print(json.dumps({"action": args.action, "error": message}), file=sys.stderr)
        return 1
