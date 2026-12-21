"""Offline source grammars shared by Git/ZIP intake, indexing and scanning."""
from functools import lru_cache
from importlib.metadata import version
import posixpath

from tree_sitter import Language, Parser
import tree_sitter_go
import tree_sitter_javascript
import tree_sitter_typescript


EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".cjs": "javascript",
    ".mjs": "javascript", ".ts": "typescript", ".cts": "typescript", ".mts": "typescript",
    ".tsx": "tsx", ".go": "go",
}
SOURCE_SUFFIXES = tuple(key.encode() for key in EXTENSIONS)
GRAMMARS = {
    "javascript": tree_sitter_javascript.language, "typescript": tree_sitter_typescript.language_typescript,
    "tsx": tree_sitter_typescript.language_tsx, "go": tree_sitter_go.language,
}
GRAMMAR_VERSION = "/".join(version(p) for p in (
    "tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript", "tree-sitter-go"))


def language(path):
    _, dot, extension = posixpath.basename(path).rpartition(".")
    return EXTENSIONS.get(dot + extension)


@lru_cache(maxsize=len(GRAMMARS))
def grammar(name):
    return Language(GRAMMARS[name]())


def syntax(name, content):
    """Reject incomplete trees rather than publishing recovered declarations as reliable."""
    content.decode("utf-8")
    if b"\0" in content:
        raise ValueError("NUL in source")
    root = Parser(grammar(name)).parse(content).root_node
    if root.has_error:
        node = root
        while not (node.is_error or node.is_missing):
            child = next((c for c in node.children if c.has_error), None)
            if child is None:
                break
            node = child
        raise ValueError(f"syntax error at line {node.start_point.row + 1}")
    return root


def text(node):
    return node.text.decode("utf-8") if node is not None else ""


def declaration(node, lang):
    """Return (kind, local name); qualify nested declarations while walking the tree."""
    name = node.child_by_field_name("name")
    kind = node.type
    if kind in {"function_declaration", "generator_function_declaration", "method_definition"} and name:
        return "function", text(name)
    if kind == "method_declaration" and lang == "go":
        params = node.child_by_field_name("receiver").named_children
        if len(params) != 1 or not (receiver := params[0].child_by_field_name("type")):
            return None
        if receiver.type == "pointer_type":
            receiver = receiver.named_children[-1]
        if receiver.type == "generic_type":
            receiver = receiver.child_by_field_name("type")
        return "function", f"{text(receiver)}.{text(name)}"
    if kind == "variable_declarator" and name and name.type == "identifier":
        value = node.child_by_field_name("value")
        if value and value.type in {"arrow_function", "function_expression", "generator_function"}:
            return "function", text(name)
    if kind in {"class_declaration", "abstract_class_declaration"} and name:
        return "class", text(name)
    if kind in {"type_spec", "type_alias", "type_alias_declaration", "interface_declaration", "enum_declaration"}:
        return "type", text(name)
    if kind in {"import_statement", "import_spec"}:
        source = node.child_by_field_name("path" if lang == "go" else "source")
        if source is not None:
            return "import", text(source)[1:-1]
    return None


def test_name(node, path):
    if path.endswith("_test.go") and node.type == "function_declaration":
        name = text(node.child_by_field_name("name"))
        if name.startswith("Test") and (len(name) == 4 or not name[4].islower()):
            return name
    if not path.endswith(".go") and direct_call(node) in {"it", "test"}:
        args = node.child_by_field_name("arguments")
        if args and args.named_child_count >= 2:
            label = args.named_children[0]
            if label.type == "string":
                return text(label)[1:-1]
    return None


def scan_rule(node, lang):
    if lang == "go" and node.type == "keyed_element":
        if text(node.child_by_field_name("key")) == "InsecureSkipVerify" and text(node.child_by_field_name("value")) == "true":
            return "GO-TLS-VERIFY", "InsecureSkipVerify is set to true; review the configuration type and its use."
    elif lang != "go" and direct_call(node) == "eval":
        return "JS-EVAL", "Direct call to eval; review which source text can reach this call."
    return None


def direct_call(node):
    if node.type == "call_expression":
        callee = node.child_by_field_name("function")
        if callee and callee.type == "identifier":
            return text(callee)
    return None


def diagnostics(lang, root):
    todo = [root]
    while todo:
        node = todo.pop()
        rule = scan_rule(node, lang)
        if rule:
            yield {"rule": rule[0], "message": rule[1], "language": lang, "analyzer": "vulntrace-tree-sitter",
                   "analyzer_version": "1:" + GRAMMAR_VERSION,
                   "line": node.start_point.row + 1, "column": node.start_point.column + 1}
        todo.extend(reversed(node.named_children))
