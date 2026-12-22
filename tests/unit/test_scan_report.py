from sqlalchemy import create_engine

from vulntrace import findings, inspector


def test_all_pages_and_latest_review(monkeypatch):
    # Substitute only the PostgreSQL JSON projection. Run the review join and counts in SQL.
    scan = dict(id=4, snapshot_id=9, report=dict(scanned_files=1, skipped_files=["other.txt"]))
    monkeypatch.setattr(findings.graph, "one", lambda *args, **kwargs: scan)
    with create_engine("sqlite://").begin() as c:
        c.exec_driver_sql("""CREATE TABLE reviewed_candidate_findings
            (id, scan_id, ordinal, status, sequence, path, line_start, rule_id, raw)""")
        c.exec_driver_sql("CREATE TABLE candidate_reviews (finding_id, sequence, actor, rationale, reviewed_at)")
        c.exec_driver_sql("INSERT INTO reviewed_candidate_findings VALUES (?,?,?,?,?,?,?,?,?)", [
            (i, 4, i, "pending", 0, "a & b.py", i, "F821", "original") for i in range(50, 0, -1)])
        c.exec_driver_sql("""INSERT INTO reviewed_candidate_findings VALUES
            (51,4,51,'unresolved',2,'a.py',51,'NEW','record'),
            (52,5,1,'pending',0,'b.py',1,'OTHER','other')""")
        c.exec_driver_sql("""INSERT INTO candidate_reviews VALUES
            (51,1,'A','old',1),(51,2,'B','need evidence',2)""")
        report = findings.export(c, 4)
        assert findings.summary(c, 4) == report["review_counts"] == dict(
            pending=50, confirmed=0, rejected=0, unresolved=1)
        items = report["findings"]
        assert [item["ordinal"] for item in items] == list(range(1, 52))
        assert items[0]["raw"] == "original" and items[0]["review"]["actor"] is None
        assert items[0]["source_citation"] == "/api/snapshots/9/source?path=a+%26+b.py&line=1"
        assert items[-1]["review"]["rationale"] == "need evidence"
        assert items[-1]["suggested_action"] == findings.guidance("NEW")
        assert findings.export(c, 100)["findings"] == []


def test_partial_coverage_visible_on_empty_scan():
    saved = dict(id=4, snapshot_id=9, total=0, report=dict(
        scanner="test", scanned_files=0, skipped_files=["<missing>"], rules=[]))
    html = inspector.render("scan", saved=saved, page=1, counts=dict.fromkeys(findings.STATUSES, 0),
                            candidates=dict(findings=[], next_after_ordinal=None))
    assert "Partial coverage" in html and "&lt;missing&gt;" in html
    assert "/api/scans/4/export" in html
