"""Local, extractive help for interpreting a saved review. No access to project files."""
import json
import re
from http.client import HTTPConnection, HTTPException
from threading import BoundedSemaphore
from time import monotonic
from typing import Annotated

from pydantic import Field

from . import graph

MODEL = "qwen2.5:1.5b"
SLOT = BoundedSemaphore(1)
GUIDE = {
    "pending": "Pending means the observation has never been reviewed. Assign a reviewer.",
    "unresolved": "Unresolved means a reviewer needs more evidence. Record what is missing.",
    "confirmed": "Confirmed means a human accepted the observation. Test outcomes remain separate.",
    "rejected": "Rejected means a human dismissed the observation. Preserve the reason for dismissal.",
    "severity": "Severity describes scanner priority. Evidence confidence remains unscored.",
    "coverage": "Skipped files are outside scan coverage. Zero findings cannot establish safety.",
    "history": "Decision history records reviewer, time and rationale. The latest sequence takes precedence.",
    "export": "Download the JSON report from the scan page for all findings and latest decisions.",
    "citation": "Use the source citation, commit and file digest to locate the original line in the snapshot.",
}


class Question(graph.Input):
    question: Annotated[str, Field(min_length=1, max_length=180)]


def lexical(question: str) -> str | None:
    def terms(value):
        return set(re.findall(r"[a-z]{4,}", value.lower())) - {"what", "does", "from", "with", "have", "this"}

    query = terms(question)
    scores = {key: len(query & terms(text)) for key, text in GUIDE.items()}
    return max(scores, key=scores.get) if any(scores.values()) else None


def semantic(question: str) -> tuple[str | None, int]:
    """One bounded selection. Only a known topic identifier may leave the model."""
    prompt = ("Choose the single help topic that best answers the question by meaning. "
              "Use none for unrelated questions. Return the topic ID as JSON.\n"
              + json.dumps(GUIDE) + "\nQuestion: " + json.dumps(question))
    body = {"model": MODEL, "stream": False, "prompt": prompt,
            "options": {"temperature": 0, "seed": 7, "num_predict": 32, "num_ctx": 2048},
            "format": {"type": "object", "properties": {
                "topic": {"type": "string", "enum": [*GUIDE, "none"]}}, "required": ["topic"]}}
    conn = HTTPConnection("127.0.0.1", 11434, timeout=15)
    try:
        conn.request("POST", "/api/generate", json.dumps(body), {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Model unavailable")
        data = json.loads(response.read(65537))
        if data["done"] is not True or data.get("done_reason") == "length":
            raise ValueError("Incomplete result")
        topic = json.loads(data["response"])["topic"]
        if topic != "none" and topic not in GUIDE:
            raise ValueError("Unknown topic")
        return (None if topic == "none" else topic), int(data["eval_count"])
    finally:
        conn.close()


def answer(question: str, record: dict) -> dict:
    start = monotonic()
    baseline = lexical(question)
    topic, tokens, mode = baseline, None, "busy"
    if SLOT.acquire(blocking=False):
        try:
            topic, tokens = semantic(question)
            mode = "local"
        except (OSError, HTTPException, ValueError, TypeError, KeyError, RecursionError):
            mode = "unavailable"
        finally:
            SLOT.release()
    fields = ("git_commit", "source_sha256", "source_citation", "analyzer_version", "severity")
    return {
        "missing_fields": [field for field in fields if not record.get(field)],
        "finding": record, "status_explanation": GUIDE[record["status"]],
        "topic": topic, "guidance": GUIDE.get(topic, "No matching review guidance found."),
        "trace": {"guide_version": 1, "model": MODEL, "mode": mode, "lexical_topic": baseline,
                  "generated_tokens": tokens, "elapsed_ms": round((monotonic() - start) * 1000)},
    }
