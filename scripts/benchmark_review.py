"""Score review help on fixed synthetic questions. Run from the project root."""
import json
from statistics import median

from vulntrace.review_assistant import GUIDE, answer

CASES = [
    ("Nobody has checked this yet. What state is it in?", "pending"),
    ("What does pending mean?", "pending"),
    ("The reviewer cannot decide yet. Which label applies?", "unresolved"),
    ("Which state means more evidence is needed?", "unresolved"),
    ("A reviewer agreed with the observation. Which state applies?", "confirmed"),
    ("Does confirmed mean the tests passed?", "confirmed"),
    ("How do I record a dismissal?", "rejected"),
    ("Which label means a person disagreed with the alert?", "rejected"),
    ("Does high priority imply high certainty?", "severity"),
    ("How is evidence confidence scored?", "severity"),
    ("What about files left out of the scan?", "coverage"),
    ("Are zero findings proof of safety?", "coverage"),
    ("Who changed the decision yesterday?", "history"),
    ("Which sequence takes precedence?", "history"),
    ("Can I save a copy of all results?", "export"),
    ("Where is the JSON download?", "export"),
    ("How can I get back to the exact line?", "citation"),
    ("Where can I find the file digest?", "citation"),
    ("What is the weather tomorrow?", None),
    ("How do I bake a cake?", None),
]


def score(predictions):
    if len(predictions) != len(CASES):
        raise ValueError("Expected one prediction per question")
    pairs = [(label, prediction) for (_, label), prediction in zip(CASES, predictions)]
    tp = sum(a == b and a is not None for a, b in pairs)
    fp = sum(a != b and b is not None for a, b in pairs)
    fn = sum(a != b and a is not None for a, b in pairs)
    return {"accuracy": sum(a == b for a, b in pairs) / len(pairs),
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn), "f1": 2 * tp / (2 * tp + fp + fn),
            "false_positives": fp, "misses": fn}


def main():
    runs = [answer(question, {"status": "pending"}) for question, _ in CASES]
    traces = [run["trace"] for run in runs]
    local = sum(t["mode"] == "local" for t in traces)
    topics = [run["topic"] for run in runs]
    print(json.dumps({
        "task": "review guidance topic selection", "cases": len(runs),
        "model": traces[0]["model"], "local_responses": local,
        "lexical": score([t["lexical_topic"] for t in traces]),
        "local_only": score(topics) if local == len(runs) else None,
        "served_with_fallback": score(topics),
        "median_ms": median(t["elapsed_ms"] for t in traces),
        "generated_tokens": sum(t["generated_tokens"] or 0 for t in traces),
        "valid_guidance_links": sum(r["topic"] in GUIDE and r["guidance"] == GUIDE[r["topic"]]
                                    for r in runs),
        "results": [{"question": q, "expected": expected, "selected": run["topic"], **run["trace"]}
                    for (q, expected), run in zip(CASES, runs)],
    }, indent=2))


if __name__ == "__main__":
    main()
