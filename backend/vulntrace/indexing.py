"""Syntax-only index. Never imports the inspected repository."""
import ast
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import PurePosixPath

from . import languages


@dataclass(frozen=True)
class Entity:
    kind: str
    qualified_name: str
    line_start: int
    line_end: int
    column_start: int
    details: dict[str, str] = field(default_factory=dict)


@dataclass
class Index:
    entities: list[Entity] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


def dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return ""


class Visitor(ast.NodeVisitor):
    def __init__(self, path: str):
        self.out = Index()
        self.scope: list[str] = []
        self.constructors: dict[str, str] = {}
        self.receivers: set[str] = set()
        filename = PurePosixPath(path).name
        self.test_file = filename.startswith("test_") or filename.endswith("_test.py")

    def emit(self, kind: str, name: str, node: ast.stmt | ast.expr, **details: str) -> None:
        self.out.entities.append(Entity(kind, ".".join([*self.scope, name]),
                                        node.lineno, node.end_lineno or node.lineno, node.col_offset, details))

    def visit_Import(self, node: ast.Import) -> None:
        for i, alias in enumerate(node.names):
            self.emit("import", f"{alias.name}#{i}", node, target=alias.name, alias=alias.asname or "")
            if not self.scope and alias.name == "fastapi":
                for typ in ("FastAPI", "APIRouter"):
                    self.constructors[f"{alias.asname or 'fastapi'}.{typ}"] = typ

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        prefix = "." * node.level + (node.module or "")
        for i, alias in enumerate(node.names):
            self.emit("import", f"{prefix}:{alias.name}#{i}", node,
                      module=prefix, target=alias.name, alias=alias.asname or "")
            if not self.scope and prefix == "fastapi" and alias.name in ("FastAPI", "APIRouter"):
                self.constructors[alias.asname or alias.name] = alias.name

    def binding(self, target: ast.expr, value: ast.expr | None) -> None:
        if not self.scope and isinstance(target, ast.Name):
            self.receivers.discard(target.id)
            if isinstance(value, ast.Call) and dotted(value.func) in self.constructors:
                self.receivers.add(target.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self.binding(target, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.binding(node.target, node.value)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.emit("class", node.name, node)
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.emit("function", node.name, node)
        if self.test_file and node.name.startswith("test_") and (
            not self.scope or (len(self.scope) == 1 and self.scope[0].startswith("Test"))
        ):
            self.emit("test_candidate", node.name, node)
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            receiver, method = dotted(decorator.func.value), decorator.func.attr
            if method not in METHODS | {"api_route", "websocket"}:
                continue
            path = next((k.value for k in decorator.keywords if k.arg == "path"),
                        decorator.args[0] if decorator.args else None)
            if (receiver not in self.receivers or method not in METHODS or
                    not isinstance(path, ast.Constant) or not isinstance(path.value, str)):
                self.out.warnings.append(f"line {decorator.lineno}: unresolved route-like decorator")
                continue
            self.emit("route", node.name, decorator, method=method.upper(),
                      declared_path=path.value, receiver=receiver)
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef


def index_grammar(lang: str, path: str, content: bytes) -> Index:
    try:
        root = languages.syntax(lang, content)
    except ValueError as exc:
        return Index(warnings=[f"not indexed: {exc}"])
    result = Index()
    todo = [(root, "")]
    while todo:
        node, scope = todo.pop()
        decl = languages.declaration(node, lang)
        test = languages.test_name(node, path)
        entries = [decl] if decl else []
        if test:
            entries.append(("test_candidate", test))
        child_scope = scope
        for kind, name in entries:
            qualified = f"{scope}.{name}" if scope else name
            # Names (including arbitrary test titles) are part of a PostgreSQL index key.
            if len(qualified.encode()) > 1024:
                return Index(warnings=["not indexed: qualified declaration exceeds 1024 bytes"])
            details = {"language": lang, "fingerprint": sha256(node.text).hexdigest()}
            if kind == "import":
                details["target"] = name
            elif kind in {"function", "class", "type"}:
                child_scope = qualified
            result.entities.append(Entity(kind, qualified, node.start_point.row + 1,
                                          node.end_point.row + 1, node.start_point.column, details))
        todo.extend((child, child_scope) for child in reversed(node.named_children))
    return result


def index_source(path: str, content: bytes) -> Index:
    lang = languages.language(path)
    if lang in languages.GRAMMARS:
        return index_grammar(lang, path, content)
    if lang != "python":
        return Index(warnings=["unsupported source language"])
    visitor = Visitor(path)
    try:
        visitor.visit(ast.parse(content, filename=path))
    except (SyntaxError, ValueError, RecursionError, UnicodeError) as exc:
        return Index(warnings=[f"not indexed: {type(exc).__name__} at line {getattr(exc, 'lineno', None)}"])
    return visitor.out
