"""Fixed toy snippets only. Parse as text, never import or execute the samples."""
import json
import subprocess
import sysconfig
from importlib.metadata import version
from pathlib import Path

from vulntrace import investigation, languages


def pairs():
    # Each tuple gives the target rule and two versions of one isolated example.
    # A None rule denotes a weakness outside the current profile.
    yield "py", "request", "S501", (
        "import requests\nrequests.get('https://example.invalid', verify=False)",
        "import requests\nrequests.get('https://example.invalid', verify=True)")
    yield "py", "yaml", "S506", (
        "import yaml\ndef parse(text): return yaml.load(text, Loader=yaml.Loader)",
        "import yaml\ndef parse(text): return yaml.safe_load(text)")
    yield "py", "client", "S501", (
        "import httpx\nclient = httpx.Client(verify=False)",
        "import httpx\nclient = httpx.Client()")
    yield "py", "token", None, (
        "import random\ndef secret_token(): return random.getrandbits(128)",
        "import secrets\ndef secret_token(): return secrets.randbits(128)")
    for ext, annotation in [("js", ""), ("ts", ": string")]:
        for name, template in [
            ("function", "function parse(text@) { return CALL(text); }"),
            ("arrow", "const parse = (text@) => CALL(text);"),
            ("method", "class Parser { parse(text@) { return CALL(text); } }"),
        ]:
            source = template.replace("@", annotation)
            yield ext, name, "JS-EVAL", (source.replace("CALL", "eval"), source.replace("CALL", "JSON.parse"))
        yield ext, "token", None, (
            "function secretToken() { return Math.random().toString(); }",
            "function secretToken() { return crypto.randomUUID(); }")
    for name, declaration in [
        ("value", "var cfg = tls.Config{InsecureSkipVerify: FLAG}"),
        ("pointer", "var cfg = &tls.Config{InsecureSkipVerify: FLAG}"),
        ("factory", "func config() tls.Config { return tls.Config{InsecureSkipVerify: FLAG} }"),
    ]:
        source = 'package sample\nimport "crypto/tls"\n' + declaration
        yield "go", name, "GO-TLS-VERIFY", (source.replace("FLAG", "true"), source.replace("FLAG", "false"))
    yield "go", "token", None, (
        'package sample\nimport "math/rand"\nfunc secretToken() uint64 { return rand.Uint64() }',
        'package sample\nimport "crypto/rand"\nfunc secretToken() string { return rand.Text() }')


def check(ext, source):
    lang = languages.language("sample." + ext)
    if lang == "python":
        # Windows select() cannot read the production subprocess pipe. Keep the
        # same profile but use stdin and communicate for these small literals.
        binary = Path(sysconfig.get_path("scripts")) / "ruff"
        result = subprocess.run(
            [str(binary), "check", "--isolated", "--no-cache", "--ignore-noqa",
             "--no-respect-gitignore", "--target-version=py312", "--select", investigation.RULES,
             "--output-format=json-lines", "--stdin-filename", "sample.py", "-"],
            check=False, input=source, text=True, capture_output=True, timeout=15)
        if result.returncode not in (0, 1):
            raise RuntimeError(result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        if any(row["code"] == "invalid-syntax" for row in rows):
            raise ValueError("Invalid Python fixture")
        return [(row["code"], row["location"]["row"]) for row in rows]
    root = languages.syntax(lang, source.encode())
    return [(row["rule"], row["line"]) for row in languages.diagnostics(lang, root)]


def measure(rows):
    tp = sum(row["outcome"] == "TP" for row in rows)
    tn = sum(row["outcome"] == "TN" for row in rows)
    fp = sum(row["outcome"] == "FP" for row in rows)
    fn = sum(row["outcome"] == "FN" for row in rows)

    def ratio(n, d):
        return round(n / d, 4) if d else None

    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "accuracy": ratio(tp + tn, len(rows)),
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn)}


def benchmark():
    rows = []
    for ext, name, rule, samples in pairs():
        for state, source in zip(("vulnerable", "patched"), samples, strict=True):
            alerts = check(ext, source)
            if rule is None and alerts:
                raise ValueError(f"Review new alerts on {ext}/{name} before assigning a target rule: {alerts}")
            hit = any(code == rule for code, _ in alerts)
            outcome = ("TP" if hit else "FN") if state == "vulnerable" else ("FP" if alerts else "TN")
            rows.append({"language": languages.language("sample." + ext), "case": name, "state": state,
                         "target": rule, "alerts": alerts, "outcome": outcome})
    controls = {
        "py": 'example = "requests.get(url, verify=False)"',
        "js": 'const two = eval("1 + 1");',
        "ts": 'const two: number = eval("1 + 1");',
        "go": "package sample\ntype Label struct { InsecureSkipVerify bool }\n"
              "var display = Label{InsecureSkipVerify: true}",
    }
    benign = []
    for ext, source in controls.items():
        alerts = check(ext, source)
        benign.append({"language": languages.language("sample." + ext), "alerts": alerts,
                       "outcome": "FP" if alerts else "TN"})
    return {"ruff": version("ruff"), "rules": investigation.RULES, "grammars": languages.GRAMMAR_VERSION,
            "including_controls": measure(rows + benign), "benign_controls": benign,
            "paired_only": measure(rows), "in_profile": measure([r for r in rows if r["target"]]),
            "by_language": {lang: measure([r for r in rows + benign if r["language"] == lang])
                            for lang in sorted({row["language"] for row in rows})},
            "samples": rows}


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2))
