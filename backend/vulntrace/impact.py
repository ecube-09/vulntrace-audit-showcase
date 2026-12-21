"""Compare immutable snapshots. Symbol identities never imply mapping confirmation."""
import ast
from copy import copy
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import Literal

from sqlalchemy import Connection, text

from . import graph, languages, lineage
from .repository import IndexErrorDetail, tree_inputs


Key = tuple[str, str, str]
Definition = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
FINGERPRINT_ALGORITHM = f"python-ast-v1:py{sys.version_info.major}.{sys.version_info.minor}"
ALGORITHM = f"python-ast-moves-v2:py{sys.version_info.major}.{sys.version_info.minor}"


def digest(value: object) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def parsed(content: bytes) -> tuple[dict, str, str, dict]:
    """Index AST nodes by their original coordinates; compare dumps without coordinates."""
    tree = ast.parse(content)
    positions = {}
    declarations = {}
    def visit(node: ast.AST, enclosing: str) -> None:
        child_scope = enclosing
        if isinstance(node, (*Definition, ast.Import, ast.ImportFrom)):
            fingerprint = digest([enclosing, ast.dump(node)])
            positions[node.lineno, node.col_offset] = fingerprint
            if isinstance(node, Definition):
                anonymous = copy(node)
                anonymous.name = "_"
                first_line = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                shape = digest(ast.dump(anonymous))
                anonymous.body = []
                signature = digest(ast.dump(anonymous))
                statements = frozenset(sorted({digest(ast.dump(child)) for child in node.body})[:96])
                declarations[node.lineno, node.col_offset] = (shape, first_line, signature, statements)
                for deco in node.decorator_list:
                    positions[deco.lineno, deco.col_offset] = fingerprint
                child_scope = fingerprint
                if isinstance(node, ast.ClassDef):
                    shell = ast.ClassDef(**{name: getattr(node, name) for name in node._fields})
                    shell.body = [n for n in node.body if not isinstance(n, Definition)]
                    child_scope = digest([enclosing, ast.dump(shell)])
        for child in ast.iter_child_nodes(node):
            visit(child, child_scope)
    visit(tree, "")
    # Module-level imports, assignments, registration and conditional definitions can
    # affect every declaration here. Exclude ordinary function bodies from this context.
    context = [ast.dump(n) for n in tree.body if not isinstance(n, Definition)]
    # Pytest also discovers fixtures/helpers within the selected test module. Cover
    # those without tying a result to the body of every sibling test in the file.
    helpers = []
    for n in tree.body:
        if isinstance(n, ast.ClassDef) and n.name.startswith("Test"):
            shell = ast.ClassDef(**{name: getattr(n, name) for name in n._fields})
            shell.body = [member for member in n.body if not (
                isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name.startswith("test_"))]
            helpers.append(ast.dump(shell))
        elif isinstance(n, Definition) and not n.name.startswith("test_"):
            helpers.append(ast.dump(n))
    return positions, digest(context), digest(helpers), declarations


@dataclass
class Inventory:
    snapshot: graph.Row
    groups: dict[Key, list[graph.Row]]
    by_id: dict[int, graph.Row]
    files: dict[str, str | None]
    inputs: dict[str, str] | None
    diagnostics: dict[str, list[str]]
    edges: list[graph.Row]
    samples: dict


def inventory(c: Connection, sid: int) -> Inventory:
    snap = graph.snapshot(c, sid)
    entities = graph.rows(c, """SELECT component_id,path,kind,qualified_name,line_start,line_end,column_start,
                               details->>'fingerprint' AS stored_fingerprint
                               FROM entity_versions WHERE snapshot_id=:s ORDER BY component_id""", s=sid)
    files = graph.rows(c, """SELECT f.path,f.sha256,f.diagnostics,b.content FROM source_files f
                            LEFT JOIN source_blobs b USING(sha256) WHERE snapshot_id=:s ORDER BY f.path""", s=sid)
    positions = {}
    samples = {}
    diagnostics = {}
    for f in files:
        path = f["path"]
        diagnostics[path] = list(f["diagnostics"])
        try:
            if f["content"] is not None:
                raw = bytes(f["content"])
                samples[path] = lineage.line_sample(raw)
                positions[path] = parsed(raw) if languages.language(path) == "python" else ({}, "", "", {})
            else:
                positions[path] = ({}, "", "", {})
        except (ValueError, SyntaxError, RecursionError, UnicodeError):
            positions[path] = ({}, "", "", {})
            diagnostics[path].append("source not comparable")
    groups: dict[Key, list[graph.Row]] = defaultdict(list)
    by_id = {}
    for e in entities:
        pos, context, helpers, declarations = positions[e["path"]]
        e["shape"], e["code_line"], e["signature"], e["statements"] = declarations.get(
            (e["line_start"], e["column_start"]), (None, None, None, frozenset()))
        body = pos.get((e["line_start"], e["column_start"]))
        parts = [context, body]
        if e["kind"] == "test_candidate":
            parts.append(helpers)
        e["fingerprint"] = e.pop("stored_fingerprint") or (digest(parts) if body else None)
        groups[e["path"], e["kind"], e["qualified_name"]].append(e)
        by_id[e["component_id"]] = e
    root = graph.one(c, "SELECT path FROM repositories WHERE id=:r", r=snap["repository_id"])
    try:
        inputs = tree_inputs(Path(root["path"]), snap["git_tree"])
    except (IndexErrorDetail, OSError, UnicodeError):
        inputs = None
    return Inventory(snap, groups, by_id, {f["path"]: f["sha256"] for f in files},
                     inputs, {p: d for p, d in diagnostics.items() if d}, graph.confirmed_edges(c, sid), samples)


def dependency_ids(edges: list[graph.Row], invariant: int, version: int) -> set[int]:
    """All transitive dependencies, not just the single displayed witness path."""
    parents: dict[int, list[int]] = defaultdict(list)
    todo = []
    for e in edges:
        if e["dependent_id"] is not None:
            parents[e["dependent_id"]].append(e["dependency_id"])
        elif (e["invariant_id"], e["version"]) == (invariant, version):
            todo.append(e["dependency_id"])
    seen = set()
    while todo:
        node = todo.pop()
        if node not in seen:
            seen.add(node)
            todo.extend(parents[node])
    return seen


def same_repository(base: Inventory, target: Inventory) -> None:
    if base.snapshot["repository_id"] != target.snapshot["repository_id"]:
        raise graph.Conflict("Snapshots must belong to the same repository")
    if base.snapshot["index_version"] != target.snapshot["index_version"]:
        raise graph.Conflict("Compare snapshots produced by the same indexer version")


def used_by_test(path: str, test_path: str) -> bool:
    fixture = Path(path)
    return fixture.name != "conftest.py" or fixture.parent in Path(test_path).parents


def compare(base: Inventory, target: Inventory) -> graph.Row:
    same_repository(base, target)
    changes = []
    affected = set()
    sides = [("base", base), ("target", target)]
    adj = {name: graph.outgoing(inv.edges) for name, inv in sides}
    same_tree = base.snapshot["git_tree"] == target.snapshot["git_tree"]
    unknown_inputs = not same_tree and (base.inputs is None or target.inputs is None)
    changed_inputs = []
    if not same_tree and base.inputs is not None and target.inputs is not None:
        changed_inputs = sorted(p for p in base.inputs.keys() | target.inputs.keys()
                                if base.inputs.get(p) != target.inputs.get(p))
    moved_files = lineage.file_moves(base, target)
    moves = lineage.symbol_moves(base, target, moved_files)
    paired_targets = {other for other, _ in moves.values()}
    for key in sorted((base.groups.keys() | target.groups.keys()) - paired_targets):
        old, new = base.groups.get(key, []), target.groups.get(key, [])
        target_key = key
        if key in moves:
            target_key, basis = moves[key]
            new = target.groups[target_key]
            kind = "moved" if target_key[0] != key[0] else "renamed"
        elif len(old) > 1 or len(new) > 1:
            if base.files.get(key[0]) == target.files.get(key[0]):
                continue
            kind = "ambiguous"
        elif ((not old and key[0] in base.diagnostics) or (not new and key[0] in target.diagnostics)):
            kind = "ambiguous"
        elif not old:
            kind = "added"
        elif not new:
            kind = "deleted"
        elif not old[0]["fingerprint"] or not new[0]["fingerprint"]:
            kind = "ambiguous"
        elif old[0]["fingerprint"] == new[0]["fingerprint"]:
            continue
        else:
            kind = "modified"
        item = {"path": target_key[0], "kind": key[1], "qualified_name": target_key[2], "change": kind}
        if key in moves:
            item.update(base_path=key[0], base_name=key[2], match_basis=basis)
            if old[0]["shape"] and new[0]["shape"]:
                item["definition_edited"] = old[0]["shape"] != new[0]["shape"]
        for side, records in [("base", old), ("target", new)]:
            paths = []
            for e in records:
                cid = e["component_id"]
                hits = graph.witnesses(adj[side], cid)
                paths.append({"component_id": cid, "invariants": hits})
                affected.update((v["invariant_id"], v["version"]) for v in hits)
            item[side] = paths
        changes.append(item)
    if changed_inputs or unknown_inputs:
        # An unscoped input can affect any check. Nested conftest fixtures apply
        # only beneath their own directory; requirements without checks stay uncertain.
        for _, inv in sides:
            revisions = {(e["invariant_id"], e["version"]) for e in inv.edges if e["invariant_id"]}
            for rev in revisions:
                tests = [inv.by_id[cid]["path"] for cid in dependency_ids(inv.edges, *rev)
                         if inv.by_id[cid]["kind"] == "test_candidate"]
                if unknown_inputs or not tests or any(used_by_test(p, t) for p in changed_inputs for t in tests):
                    affected.add(rev)
    checks = []
    for iid, version in sorted(affected):
        entry = {"invariant_id": iid, "version": version}
        for side, inv in sides:
            ids = dependency_ids(inv.edges, iid, version)
            entry[f"{side}_tests"] = sorted(cid for cid in ids if inv.by_id[cid]["kind"] == "test_candidate")
        candidates = set(entry["target_tests"])
        for cid in entry["base_tests"]:
            test = base.by_id[cid]
            key = (test["path"], test["kind"], test["qualified_name"])
            matches = target.groups.get(moves.get(key, (key, None))[0], [])
            if len(base.groups[key]) == len(matches) == 1:
                candidates.add(matches[0]["component_id"])
                if key in moves:
                    entry.setdefault("moved_base_tests", {})[str(cid)] = matches[0]["component_id"]
        entry["target_test_candidates"] = sorted(candidates)
        checks.append(entry)
    algorithm = "polyglot-moves-v1" if base.snapshot["index_version"].startswith("polyglot-") else ALGORITHM
    return {"algorithm": algorithm, "base_commit": base.snapshot["git_commit"],
            "target_commit": target.snapshot["git_commit"], "changes": changes,
            "changed_files": sorted(p for p in base.files.keys() | target.files.keys()
                                    if p not in base.files or p not in target.files or base.files[p] != target.files[p]),
             "file_moves": moved_files, "changed_runtime_inputs": changed_inputs, "runtime_inputs_unknown": unknown_inputs,
            "diagnostics": {side: inv.diagnostics for side, inv in sides}, "affected": checks}


def record(c: Connection, base_id: int, target_id: int) -> graph.Row:
    report = compare(inventory(c, base_id), inventory(c, target_id))
    return publish(c, "impact_reports", base_id, target_id, report)


def publish(c: Connection, table: Literal["impact_reports", "assessments"],
            base_id: int, target_id: int, report: graph.Row) -> graph.Row:
    if table not in {"impact_reports", "assessments"}:
        raise ValueError("Unknown history table")
    args = dict(b=base_id, t=target_id, digest=digest(report))
    # The unique index deduplicates concurrent requests. Repeatable-read writers may
    # receive a serialization conflict; the API returns a retryable conflict.
    c.execute(text(f"""INSERT INTO {table}(base_id,target_id,digest,report)
              VALUES (:b,:t,:digest,CAST(:report AS jsonb)) ON CONFLICT DO NOTHING"""),
              {**args, "report": json.dumps(report)})
    return graph.one(c, f"SELECT * FROM {table} WHERE base_id=:b AND target_id=:t AND digest=:digest", **args)
