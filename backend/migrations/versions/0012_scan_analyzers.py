"""Preserve per-observation analyzer identity in a mixed-language scan."""
from alembic import op

revision = "0012_scan_analyzers"
down_revision = "0011_backfill_candidates"
branch_labels = depends_on = None
depends_on = None


def projection(per_finding):
    analyzer = """CASE WHEN finding->>'kind' = 'advisory_version_match'
        THEN 'vulntrace-advisory' ELSE report->>'scanner' END"""
    version = """CASE WHEN finding->>'kind' = 'advisory_version_match'
        THEN COALESCE(report->>'profile', report->>'version') ELSE report->>'version' END"""
    if per_finding:
        analyzer = f"COALESCE(finding->>'analyzer', {analyzer})"
        version = f"COALESCE(finding->>'analyzer_version', {version})"
    op.execute(f"""
        CREATE OR REPLACE FUNCTION vt_publish_scan_findings(scan_key bigint, details jsonb DEFAULT '[]'::jsonb)
        RETURNS void LANGUAGE sql AS $$
            WITH observations AS (
                SELECT s.id, s.snapshot_id, s.created_at, o.ordinal, o.finding,
                       details -> (o.ordinal::integer - 1) AS detail,
                       {analyzer} AS analyzer, {version} AS analyzer_version
                FROM scans s CROSS JOIN LATERAL
                    jsonb_array_elements(s.report->'findings') WITH ORDINALITY AS o(finding, ordinal)
                WHERE s.id=scan_key
            )
            INSERT INTO candidate_findings(scan_id, snapshot_id, ordinal, analyzer, analyzer_version,
                rule_id, kind, message, severity, path, source_sha256, line_start, column_start,
                line_end, column_end, fingerprint, raw_format, raw, created_at)
            SELECT id, snapshot_id, ordinal, analyzer, analyzer_version, finding->>'rule',
                   COALESCE(finding->>'kind', CASE WHEN finding->>'rule' = 'invalid-syntax'
                            THEN 'syntax_diagnostic' ELSE 'static_analysis' END),
                   finding->>'message', detail->>'severity', finding->>'path',
                   (SELECT f.sha256 FROM source_files f WHERE f.snapshot_id=o.snapshot_id
                        AND f.path=o.finding->>'path' AND f.sha256=o.finding->>'sha256'),
                   (finding->>'line')::integer, (finding->>'column')::integer,
                   (detail->>'line_end')::integer, (detail->>'column_end')::integer,
                   encode(sha256(convert_to(jsonb_build_array(analyzer, finding->'rule', finding->'path',
                          finding->'sha256', finding->'line', finding->'column', finding->'message')::text,
                          'UTF8')), 'hex'),
                   COALESCE(detail->>'raw_format', 'scan-finding'), COALESCE(detail->'raw', finding), created_at
            FROM observations o ORDER BY ordinal ON CONFLICT (scan_id, ordinal) DO NOTHING
        $$;
    """)


def upgrade():
    projection(per_finding=True)


def downgrade():
    projection(per_finding=False)
