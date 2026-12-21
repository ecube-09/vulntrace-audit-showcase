"""Bounded text diffs of immutable, indexed file bytes."""

from difflib import unified_diff
from itertools import islice

from . import graph, investigation


def read(c, report_id, path):
    pair = graph.one(
        c,
        """SELECT base_id,target_id,report->'changed_files' AS paths, report->'file_moves' AS moves
        FROM impact_reports WHERE id=:i""",
        i=report_id,
    )
    if path not in pair["paths"]:
        raise graph.Missing("File is not a changed indexed file in this comparison")
    move = next((m for m in pair["moves"] or [] if path in (m["base"], m["target"])), None)
    old_path, new_path = (move["base"], move["target"]) if move else (path, path)
    rows = graph.rows(
        c,
        """SELECT snapshot_id,sha256,content FROM source_files LEFT JOIN source_blobs
        USING(sha256) WHERE (path=:old AND snapshot_id=:b) OR (path=:new AND snapshot_id=:t)""",
        old=old_path, new=new_path,
        b=pair["base_id"],
        t=pair["target_id"],
    )
    files = {r["snapshot_id"]: r for r in rows}
    lines, origins = [], []
    for sid, location in [(pair["base_id"], old_path), (pair["target_id"], new_path)]:
        file = files.get(sid)
        origins.append({"sid": sid, "path": location, "present": file is not None, "sha256": file["sha256"] if file else None})
        if file is None:
            lines.append([])
            continue
        if file["content"] is None:
            raise graph.Conflict("File was indexed without retained source bytes")
        try:
            source = investigation.decode(bytes(file["content"]), location)
        except (ValueError, SyntaxError, LookupError) as exc:
            raise graph.Conflict("Stored file encoding cannot be decoded") from exc
        split = source.splitlines(keepends=True)
        if len(split) > 5000 or len(source) > 512_000:
            raise graph.Conflict(
                "Diff limit: 5,000 lines and 512,000 characters per side. Use the source explorer."
            )
        lines.append(split)
    diff = list(
        islice(unified_diff(*lines, fromfile=f"baseline/{old_path}", tofile=f"target/{new_path}", lineterm=""), 601)
    )
    return {
        "path": path,
        "origins": origins,
        "lines": [s.removesuffix("\n") for s in diff[:600]],
        "limited": len(diff) > 600,
    }
