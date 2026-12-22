"""Atomic publication and readback of a versioned source index."""
from dataclasses import asdict
from contextlib import nullcontext
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from typing import Any

from dotenv import dotenv_values
from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.engine import make_url

from .indexing import Index, index_source
from .languages import GRAMMAR_VERSION
from .repository import IndexErrorDetail, read_revision


INDEX_VERSION = f"polyglot-v1:py{sys.version_info.major}.{sys.version_info.minor}:ts{GRAMMAR_VERSION}"


def database() -> Engine:
    url = os.environ.get("VULNTRACE_DATABASE_URL")
    if url is None:
        url = dotenv_values(Path.cwd() / ".env").get("VULNTRACE_DATABASE_URL")
    if not url or make_url(url).drivername != "postgresql+psycopg":
        raise ValueError("Set VULNTRACE_DATABASE_URL to a postgresql+psycopg:// URL")
    return create_engine(url, hide_parameters=True)


def import_commit(db: Engine | Connection, root: Path, commit: str, *, archive_input=False) -> int:
    revision = read_revision(root, commit, archive_input=archive_input)
    indexed = [(s, index_source(s.path, s.content) if s.content is not None
                else Index(warnings=[s.warning or "not indexed"])) for s in revision.sources]
    with (db.begin() if isinstance(db, Engine) else nullcontext(db)) as con:
        path = {"path": str(revision.root)}
        con.execute(text("INSERT INTO repositories(path) VALUES (:path) ON CONFLICT DO NOTHING"), path)
        repo = con.execute(text("SELECT id FROM repositories WHERE path=:path"), path).scalar_one()
        params = {"repo": repo, "commit": commit, "version": INDEX_VERSION, "tree": revision.tree}
        sid = con.execute(text("""
            INSERT INTO snapshots(repository_id,git_commit,git_tree,index_version)
            VALUES (:repo,:commit,:tree,:version) ON CONFLICT DO NOTHING RETURNING id
        """), params).scalar_one_or_none()
        if sid is None:
            return con.execute(text("""
                SELECT id FROM snapshots WHERE repository_id=:repo
                AND git_commit=:commit AND index_version=:version
            """), params).scalar_one()
        for source, index in indexed:
            digest = None
            if source.content is not None:
                digest = sha256(source.content).hexdigest()
                con.execute(text("""
                    INSERT INTO source_blobs(sha256,content) VALUES (:digest,:content)
                    ON CONFLICT DO NOTHING
                """), {"digest": digest, "content": source.content})
            file = {"sid": sid, "path": source.path}
            con.execute(text("""
                INSERT INTO source_files(snapshot_id,path,sha256,diagnostics)
                VALUES (:sid,:path,:digest,CAST(:warnings AS jsonb))
            """), {**file, "digest": digest, "warnings": json.dumps(index.warnings)})
            if index.entities:
                con.execute(text("""
                    INSERT INTO entity_versions(snapshot_id,path,kind,qualified_name,line_start,
                        line_end,column_start,details) VALUES (:sid,:path,:kind,:qualified_name,
                        :line_start,:line_end,:column_start,CAST(:details AS jsonb))
                """), [{**file, **asdict(e), "details": json.dumps(e.details)} for e in index.entities])
    return sid


def inspect_snapshot(db: Engine, sid: int) -> dict[str, Any]:
    params = {"sid": sid}
    with db.connect() as con:
        row = con.execute(text("""
            SELECT s.*,r.path AS repository_path FROM snapshots s JOIN repositories r
            ON s.repository_id=r.id WHERE s.id=:sid
        """), params).mappings().one_or_none()
        if row is None:
            raise IndexErrorDetail("Unknown snapshot ID")
        return {
            **row, "indexed_at": row["indexed_at"].isoformat(),
            "files": [dict(r) for r in con.execute(text("""
                SELECT path,sha256,diagnostics FROM source_files WHERE snapshot_id=:sid ORDER BY path
            """), params).mappings()],
            "entities": [dict(r) for r in con.execute(text("""
                SELECT path,kind,qualified_name,line_start,line_end,column_start,details
                FROM entity_versions WHERE snapshot_id=:sid
                ORDER BY path,line_start,column_start,kind,qualified_name
            """), params).mappings()],
        }
