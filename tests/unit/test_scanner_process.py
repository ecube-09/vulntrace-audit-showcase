"""Exercise real pipes, including Windows where select() cannot read them."""
import subprocess
import sys

import pytest
from vulntrace import graph, investigation


def test_ruff_pipe(tmp_path):
    sample = tmp_path / "sample.py"
    sample.write_text("answer = 42\n", encoding="utf-8")
    assert investigation.diagnostics(tmp_path) == []
    sample.write_text("answer = undefined_name\n", encoding="utf-8")
    row, = investigation.diagnostics(tmp_path)
    assert row["code"] == "F821"
    assert row["location"]["row"] == 1


@pytest.mark.parametrize(("script", "message"), [
    ("import time; time.sleep(10)", "exceeded 60 seconds"),
    ("import sys; sys.stdout.buffer.write(b'x' * 1000000)", "diagnostic limit"),
    ("raise SystemExit(2)", "did not complete"),
])
def test_process_errors_reap_child(tmp_path, monkeypatch, script, message):
    launch = subprocess.Popen
    children = []

    def substitute(command, **kwargs):
        child = launch([sys.executable, "-I", "-S", "-c", script], **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", substitute)
    monkeypatch.setattr(investigation, "OUTPUT_LIMIT", 128)
    monkeypatch.setattr(investigation, "SCAN_TIMEOUT", 0.2 if "sleep" in script else 5)
    with pytest.raises(graph.Conflict, match=message):
        investigation.diagnostics(tmp_path)
    child, = children
    assert child.returncode is not None
    assert child.stdout.closed
