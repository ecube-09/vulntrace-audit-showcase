"""Source-level architecture observations, never inputs to reviewed impact traversal."""

import ast
from collections import Counter, defaultdict
from pathlib import PurePosixPath
import posixpath

from . import graph, languages


def module_name(path):
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if parts[:1] == ["src"]:
        parts = parts[1:]
    if parts[-1:] == ["__init__"]:
        parts.pop()
    return ".".join(parts)


def local_module(path, details, modules):
    module = details.get("module", details["target"])
    dots = len(module) - len(module.lstrip("."))
    if dots:
        package = module_name(path).split(".")
        if not path.endswith("/__init__.py"):
            package.pop()
        if dots > len(package):
            return None
        prefix = package[: len(package) - dots + 1]
        module = ".".join(filter(None, [*prefix, module[dots:]]))
    # `from . import name` may refer to a package attribute. Match a stored
    # module path only; this is deliberately not an assertion about dispatch.
    if details.get("module", "").strip(".") == "" and dots:
        module += "." + details["target"]
    candidates = modules.get(module, [])
    return candidates[0] if len(candidates) == 1 else None


def bindings(node):
    """Names whose binding cannot be treated as a unique module-level function."""
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return [node.id]
    if isinstance(node, ast.arg):
        return [node.arg]
    if isinstance(node, ast.alias):
        return [node.asname or node.name.split(".")[0]]
    if isinstance(
        node,
        (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar),
    ):
        return [node.name] if node.name else []
    if isinstance(node, ast.MatchMapping) and node.rest:
        return [node.rest]
    return []


def module_bindings(tree):
    counts = Counter()
    pending = list(tree.body)
    while pending:
        node = pending.pop()
        counts.update(bindings(node))
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))
    # Globals assigned inside a function can replace the module binding too.
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            counts.update(node.names)
    return counts


class LocalCalls(ast.NodeVisitor):
    def __init__(self, funcs, module_names, imports, resolve, emit, path):
        self.functions = funcs
        self.module_names = module_names
        self.imports = imports
        self.resolve = resolve
        self.emit = emit
        self.path = path
        self.locals = {}
        self.scope = []
        self.caller = None
        self.shadows = set()

    def visit_ClassDef(self, node):
        previous = self.caller
        self.caller = None
        self.scope.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self.scope.pop()
        self.caller = previous

    def visit_FunctionDef(self, node):
        self.scope.append(node.name)
        occurrences = self.functions.get(".".join(self.scope), [])
        previous = self.caller, self.shadows, self.locals
        self.caller = next((f for f in occurrences if f["line_start"] == node.lineno), None)
        # Include enclosing bindings and conservatively suppress nested bindings.
        bound = Counter(name for child in ast.walk(node) if child is not node for name in bindings(child))
        self.shadows = self.shadows.union(bound)
        self.locals = {name: binding for name, binding in self.locals.items() if name not in bound}
        for name, binding in import_bindings(node, self.path).items():
            if bound[name] == 1:
                self.locals[name] = binding
        for statement in node.body:
            self.visit(statement)
        self.caller, self.shadows, self.locals = previous
        self.scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node):
        expression = node.func
        suffix = []
        while isinstance(expression, ast.Attribute):
            suffix.append(expression.attr)
            expression = expression.value
        if self.caller and isinstance(expression, ast.Name):
            name = expression.id
            if name in self.locals:
                target = self.resolve(self.locals[name], list(reversed(suffix)))
                if target:
                    self.emit(self.caller, target, node.lineno)
            elif self.module_names[name] == 1 and "*" not in self.module_names and name not in self.shadows:
                if name in self.imports:
                    target = self.resolve(self.imports[name], list(reversed(suffix)))
                    if target:
                        self.emit(self.caller, target, node.lineno)
                elif not suffix and len(self.functions.get(name, [])) == 1:
                    self.emit(self.caller, self.functions[name][0], node.lineno)
        self.generic_visit(node)


def import_bindings(tree, path):
    """Unconditional imports directly in this scope, respecting aliases and relative paths."""
    result = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                parts = alias.name.split(".")
                result[alias.asname or parts[0]] = (alias.name, [] if alias.asname else parts[1:], None)
        elif isinstance(stmt, ast.ImportFrom):
            package = module_name(path).split(".")
            if PurePosixPath(path).name != "__init__.py":
                package.pop()
            if stmt.level > len(package):
                continue
            prefix = package[:len(package) + 1 - stmt.level] if stmt.level else []
            module = ".".join(filter(None, [*prefix, stmt.module]))
            for alias in stmt.names:
                result[alias.asname or alias.name] = (module, [], alias.name)
    return result


def observe(files, components, limit=20000):
    modules = defaultdict(list)
    declarations = defaultdict(list)
    web_files = {p for p, content in files if content is not None and languages.language(p) in {"javascript", "typescript", "tsx"}}
    for path, _ in files:
        if languages.language(path) == "python":
            modules[module_name(path)].append(path)
    for item in components:
        declarations[item["path"]].append(item)
    edges, skipped = [], []
    module_counts = {}
    imports = {}
    exported = {}
    for path, content in files:
        if content is None or languages.language(path) != "python":
            continue
        try:
            tree = ast.parse(content)
            counts = module_bindings(tree)
            module_counts[path] = counts
            imports[path] = import_bindings(tree, path)
            functions = (ast.FunctionDef, ast.AsyncFunctionDef)
            direct = {n.name for n in tree.body if isinstance(n, functions) and counts[n.name] == 1}
            for cls in tree.body:
                if isinstance(cls, ast.ClassDef) and counts[cls.name] == 1:
                    members = module_bindings(cls)
                    direct.update(f"{cls.name}.{n.name}" for n in cls.body
                                  if isinstance(n, functions) and members[n.name] == 1)
            exported[path] = {e["qualified_name"]: e for e in declarations[path]
                              if e["kind"] == "function" and e["qualified_name"] in direct
                              and "*" not in counts}
        except (ValueError, SyntaxError, RecursionError):
            continue

    def resolve(binding, suffix, seen=()):
        module, required, member = binding
        if suffix[:len(required)] != required:
            return None
        names = ([member] if member else []) + suffix[len(required):]
        for i, name in enumerate(names):
            paths = modules.get(module, [])
            if len(paths) > 1:
                return None
            if paths:
                p = paths[0]
                counts = module_counts.get(p, {})
                if "*" in counts or p not in module_counts:
                    return None
                if name in counts:
                    if counts[name] != 1:
                        return None
                    if name in imports[p]:
                        if (p, name) in seen or len(seen) >= 16:
                            return None
                        forwarded = imports[p][name]
                        if forwarded != (module, [], name):
                            return resolve(forwarded, names[i+1:], (*seen, (p, name)))
                    else:
                        return exported[p].get(".".join(names[i:]))
                if PurePosixPath(p).name != "__init__.py":
                    return None
            module = ".".join(filter(None, [module, name]))
        return None

    def add(kind, source, destination, path, line):
        if len(edges) < limit:
            edges.append(
                {
                    "id": f"syntax:{len(edges)}",
                    "type": kind,
                    "from": source,
                    "to": destination,
                    "path": path,
                    "line": line,
                }
            )

    for path, content in files:
        python = languages.language(path) == "python"
        if content is None or (python and path not in module_counts):
            skipped.append(path)
            continue
        funcs, classes = defaultdict(list), defaultdict(list)
        for item in declarations[path]:
            kind, name = item["kind"], item["qualified_name"]
            if kind == "function":
                funcs[name].append(item)
            elif kind in {"class", "type"}:
                classes[name].append(item)
            elif kind == "import":
                target = item["details"]["target"]
                other = None
                if python:
                    other = local_module(path, item["details"], modules)
                elif path in web_files and target.startswith(("./", "../")):
                    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
                    if resolved in web_files:
                        other = resolved
                if other:
                    add("imports", "file:" + path, "file:" + other, path, item["line_start"])
        for item in declarations[path]:
            parent = classes.get(item["qualified_name"].rpartition(".")[0], [])
            if item["kind"] in {"class", "function"} and len(parent) == 1:
                add(
                    "declares",
                    f"c{parent[0]['component_id']}",
                    f"c{item['component_id']}",
                    path,
                    item["line_start"],
                )
        if not python:
            if len(edges) >= limit:
                return {"edges": edges, "limited": True, "skipped": skipped}
            continue
        try:
            tree = ast.parse(content)
        except (ValueError, SyntaxError, RecursionError):
            skipped.append(path)
            continue

        def emit_call(caller, callee, line):
            if len(edges) >= limit:
                return
            add("calls", f"c{caller['component_id']}", f"c{callee['component_id']}", path, line)
            edges[-1]["scope"] = "same-module" if callee["path"] == path else "cross-module"

        try:
            LocalCalls(funcs, module_counts[path], imports[path], resolve, emit_call, path).visit(tree)
        except RecursionError:
            skipped.append(path)
        if len(edges) >= limit:
            return {"edges": edges[:limit], "limited": True, "skipped": skipped}
    return {"edges": edges, "limited": False, "skipped": skipped}


def read(c, sid):
    return inventory(c, sid)[0]


def inventory(c, sid):
    graph.snapshot(c, sid)
    files = graph.rows(
        c,
        """SELECT path,content,diagnostics FROM source_files LEFT JOIN source_blobs USING(sha256)
        WHERE snapshot_id=:sid ORDER BY path""",
        sid=sid,
    )
    components = graph.components(c, sid)
    sources = []
    for file in files:
        available = file["content"] is not None
        if languages.language(file["path"]) != "python" and file["diagnostics"]:
            available = False
        sources.append((file["path"], bytes(file["content"]) if available else None))
    return observe(sources, components), components


def relation_index(observed, components, moves=None, paths=None):
    names = {f"c{e['component_id']}": (e["path"], e["kind"], e["qualified_name"]) for e in components}
    multiplicity = Counter(names.values())
    indexed = defaultdict(list)
    ambiguous = set()
    for edge in observed["edges"]:
        endpoints = [
            names[n] if n in names else (n.removeprefix("file:"), "file", "")
            for n in (edge["from"], edge["to"])
        ]
        translated = [(moves or {}).get(e, ((paths or {}).get(e[0], e[0]), *e[1:])) for e in endpoints]
        key = (edge["type"], *translated)
        if any(multiplicity[e] > 1 for e in endpoints):
            ambiguous.add(key)
        indexed[key].append(edge)
    return indexed, ambiguous


def compare(c, iid, change, relation, query, page):
    pair = graph.one(c, "SELECT base_id,target_id,report FROM impact_reports WHERE id=:i", i=iid)
    report = pair.pop("report")
    base, bc = inventory(c, pair["base_id"])
    target, tc = inventory(c, pair["target_id"])
    if base["limited"] or target["limited"]:
        raise graph.Conflict(
            "Structural inventory reached its limit; a complete edge comparison is unavailable."
        )
    paths = {m["base"]: m["target"] for m in report.get("file_moves", [])}
    moved = {(c["base_path"], c["kind"], c["base_name"]): (c["path"], c["kind"], c["qualified_name"])
             for c in report["changes"] if "base_path" in c}
    old, a = relation_index(base, bc, moved, paths)
    new, b = relation_index(target, tc)
    uncertain = a | b
    skipped = {paths.get(p,p) for p in base["skipped"]} | set(target["skipped"])
    rows = []
    for key in sorted(old.keys() | new.keys()):
        kind, source, destination = key
        previous, current = old.get(key, ()), new.get(key, ())
        if key in uncertain or source[0] in skipped or destination[0] in skipped:
            state = "uncertain"
        elif not previous:
            state = "added"
        elif not current:
            state = "removed"
        elif len(previous) != len(current):
            state = "count changed"
        else:
            state = "retained"
        scope = (current or previous)[0].get("scope")
        if (change and state != change) or (relation and relation not in (kind, f"{scope} {kind}")):
            continue
        if query.casefold() not in " ".join((*source, *destination)).casefold():
            continue
        rows.append(
            {
                "type": kind,
                "source": source,
                "destination": destination,
                "state": state,
                "base_count": len(previous),
                "target_count": len(current),
                "base_site": previous[0] if previous else None,
                "target_site": current[0] if current else None,
            }
        )
    return {
        **pair,
        "rows": rows[(page - 1) * 40 : page * 40],
        "total": len(rows),
        "page": page,
        "skipped": sorted(skipped),
    }
