"""Cite direct credential flows into Python logging; never import snapshot code."""
import ast


RULE = "PY-CREDENTIAL-LOG"
VERSION = "1"
PARAMETERS = {"password", "passwd", "api_key", "access_token", "refresh_token", "client_secret"}
METHODS = {"debug", "info", "warning", "error", "exception", "critical"}
FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)


def function_findings(fn, modules):
    """Follow a parameter or one plain copy in the straight-line prefix of a function."""
    args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    args.extend(arg for arg in (fn.args.vararg, fn.args.kwarg) if arg)
    modules = modules.difference(arg.arg for arg in args)
    values = {arg.arg: [(arg.lineno, f"Parameter: {arg.arg}")] for arg in args if arg.arg in PARAMETERS}
    if not values:
        return
    for stmt in fn.body:
        if isinstance(stmt, (ast.Expr, ast.Assign)) and any(isinstance(n, ast.NamedExpr) for n in ast.walk(stmt)):
            break  # An embedded assignment can change a tracked binding inside an expression.
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            modules.discard(name)
            origin = values.get(stmt.value.id) if isinstance(stmt.value, ast.Name) else None
            values.pop(name, None)
            if origin and len(origin) == 1:
                values[name] = [*origin, (stmt.lineno, f"Local copy: {name}")]
            continue
        if not isinstance(stmt, ast.Expr):
            break
        call = stmt.value
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
            continue
        receiver = call.func.value
        if not isinstance(receiver, ast.Name) or receiver.id not in modules or call.func.attr not in METHODS:
            continue
        for arg in call.args:
            if isinstance(arg, ast.Name) and arg.id in values:
                trace = [*values[arg.id], (call.lineno, f"Logging call: {receiver.id}.{call.func.attr}")]
                yield {
                    "rule": RULE, "analyzer": "vulntrace-python-flow", "analyzer_version": VERSION,
                    "language": "python", "kind": "credential_log_flow",
                    "message": f"{fn.name} passes {arg.id} to {receiver.id}.{call.func.attr}.",
                    "line": call.lineno, "column": call.col_offset + 1,
                    "trace": [{"line": line, "label": label} for line, label in trace],
                }
                break  # One candidate per logging call.


def matches(source):
    if "logging" not in source:
        return
    try:
        module = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return  # Ruff reports invalid syntax independently.
    modules = {alias.asname or "logging" for stmt in module.body if isinstance(stmt, ast.Import)
               for alias in stmt.names if alias.name == "logging"}
    if not modules:
        return
    # Drop names rebound elsewhere at module scope. A method or parameter in a
    # different scope with the same spelling does not replace the imported module.
    pending = list(module.body)
    while pending and modules:
        node = pending.pop()
        if isinstance(node, (*FUNCTION, ast.ClassDef)):
            modules.discard(node.name)
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            modules.discard(node.id)
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    return
                modules.discard(alias.asname or alias.name)
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name != "logging":
                    modules.discard(alias.asname or alias.name.split(".")[0])
        pending.extend(ast.iter_child_nodes(node))
    for stmt in module.body:
        functions = stmt.body if isinstance(stmt, ast.ClassDef) else (stmt,)
        for fn in functions:
            if isinstance(fn, FUNCTION):
                yield from function_findings(fn, modules)
