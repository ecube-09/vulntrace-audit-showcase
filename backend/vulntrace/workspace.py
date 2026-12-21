"""Read models for cross-snapshot navigation; no assurance decisions are made here."""
from sqlalchemy import Connection

from . import graph


def inventory(c: Connection) -> list:
    return graph.rows(c, """SELECT s.id,s.repository_id,r.path,s.git_commit,s.index_version,
        s.indexed_at AS created_at,
        (SELECT count(*) FROM source_files WHERE snapshot_id=s.id) AS files,
        (SELECT count(*) FROM entity_versions WHERE snapshot_id=s.id) AS components,
        EXISTS (SELECT 1 FROM archive_imports WHERE snapshot_id=s.id) AS archived
        FROM snapshots s JOIN repositories r ON r.id=s.repository_id ORDER BY s.id DESC""")


def overview(c: Connection) -> dict:
    comparisons = graph.rows(c, """SELECT id,base_id,target_id,created_at,
        jsonb_array_length(report->'affected') AS requirements,
        jsonb_array_length(report->'changes') AS changes,
        jsonb_array_length(report->'changed_files') AS files
        FROM impact_reports ORDER BY created_at DESC,id DESC LIMIT 5""")
    counts = graph.one(c, """SELECT (SELECT count(*) FROM repositories) AS repositories,
        (SELECT count(*) FROM impact_reports) AS comparisons,
        (SELECT count(*) FROM reviewed_mappings WHERE status='pending') AS pending,
        (SELECT count(*) FROM verification_runs WHERE report @? '$.checks[*] ? (@.outcome == "failed" || @.outcome == "infrastructure_error" || @.outcome == "inconclusive")'
          OR jsonb_array_length(report->'blocked')>0) AS attention_runs""")
    pending = graph.rows(c, """SELECT id,snapshot_id,rationale FROM reviewed_mappings
        WHERE status='pending' ORDER BY proposed_at DESC,id DESC LIMIT 10""")
    runs = graph.rows(c, """SELECT id,target_id FROM verification_runs
        WHERE report @? '$.checks[*] ? (@.outcome == "failed" || @.outcome == "infrastructure_error" || @.outcome == "inconclusive")'
           OR jsonb_array_length(report->'blocked')>0 ORDER BY created_at DESC LIMIT 10""")
    return {"comparisons": comparisons, "counts": counts, "pending": pending, "runs": runs,
            "activity": history(c, "", 1, 6)}


EVENTS = """
    SELECT 'snapshot' AS kind,id::text AS ref,id AS sid,indexed_at AS at,
        'Snapshot indexed' AS title FROM snapshots
    UNION ALL SELECT 'comparison',id::text,target_id,created_at,'Comparison recorded' FROM impact_reports
    UNION ALL SELECT 'note',n.impact_id::text,i.target_id,n.created_at,'Investigation note by '||n.actor
        FROM investigation_notes n JOIN impact_reports i ON i.id=n.impact_id
    UNION ALL SELECT 'review',r.mapping_id::text,m.snapshot_id,r.reviewed_at,
        'Mapping '||r.status||' by '||r.actor FROM mapping_reviews r JOIN mappings m ON m.id=r.mapping_id
    UNION ALL SELECT 'verification',id::text,target_id,created_at,'Verification run recorded' FROM verification_runs
    UNION ALL SELECT 'evidence',id::text,snapshot_id,recorded_at,'Test observation: '||outcome FROM evidence
    UNION ALL SELECT 'scan',id::text,snapshot_id,created_at,'Static scan recorded' FROM scans
    UNION ALL SELECT 'finding review',r.finding_id::text||':'||r.sequence,f.snapshot_id,r.reviewed_at,
        f.rule_id||' '||r.status||' by '||r.actor FROM candidate_reviews r
        JOIN candidate_findings f ON f.id=r.finding_id
    UNION ALL SELECT 'assessment',id::text,target_id,created_at,'Assessment saved' FROM assessments
    UNION ALL SELECT 'report',r.id::text,a.target_id,r.created_at,'Assurance report published'
        FROM assurance_reports r JOIN assessments a ON a.id=r.assessment_id
"""


def history(c: Connection, kind: str, page: int, size: int = 40) -> list:
    return graph.rows(c, f"""SELECT * FROM ({EVENTS}) events WHERE kind=:kind OR :kind=''
        ORDER BY at DESC,kind,ref DESC OFFSET :offset LIMIT :size""",
        kind=kind, offset=(page-1)*size, size=size)


def search(c: Connection, query: str) -> list:
    if not query.strip():
        return []
    return graph.rows(c, """WITH catalogue(kind,label,sid,ref) AS (
        SELECT 'repository',r.path,max(s.id),r.id FROM repositories r
          JOIN snapshots s ON s.repository_id=r.id GROUP BY r.id
        UNION ALL SELECT 'snapshot','Snapshot '||id||' · '||git_commit,id,id FROM snapshots
        UNION ALL SELECT kind,qualified_name||' · '||path,snapshot_id,component_id FROM entity_versions
        UNION ALL SELECT 'file',path,snapshot_id,0 FROM source_files
        UNION ALL SELECT 'requirement',v.title||' · '||i.key,
           (SELECT max(id) FROM snapshots WHERE repository_id=i.repository_id),i.id
           FROM invariants i JOIN invariant_versions v ON v.invariant_id=i.id
        UNION ALL SELECT 'comparison','Comparison '||id||' · '||(report->>'base_commit')||' → '||
           (report->>'target_commit'),target_id,id FROM impact_reports
        UNION ALL SELECT 'report','Report '||r.id,a.target_id,r.id FROM assurance_reports r
           JOIN assessments a ON a.id=r.assessment_id)
        SELECT * FROM catalogue WHERE strpos(lower(label),lower(:q))>0
        ORDER BY length(label),sid DESC,kind,ref LIMIT 80""", q=query.strip())
