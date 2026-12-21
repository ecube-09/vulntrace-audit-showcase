# VulnTrace

Repository-level security assurance for Python, JavaScript, TypeScript and Go. Deterministic verification supplies evidence;
AI may explain it but cannot establish assurance. A changed implementation is not a failed invariant.

Current deliverable: milestones 1–7. Import Git commits or ZIP snapshots, compare changes,
scan stored source, run reviewed Pytest checks in isolated containers, and publish cited reports.
Trusted single-case JUnit results can also be imported; see the [language matrix](README.md#what-it-has-achieved). Neither a source change nor a dependency
trace establishes that a requirement failed.

## Local setup

From the project root, use Python 3.12 or 3.13, uv, Git, and PostgreSQL 16.
The commands below use Docker Compose for the database. If using an existing PostgreSQL
database, skip Compose and set the URL to that database instead. The database must be UTF-8
and the application role must be able to migrate its schema.

```sh
uv sync --locked --python 3.12
export VULNTRACE_DB_PASSWORD="$(openssl rand -hex 24)"   # retain this value for this volume
docker compose up -d --wait db
export VULNTRACE_DATABASE_URL="postgresql+psycopg://vulntrace:${VULNTRACE_DB_PASSWORD}@127.0.0.1:55432/vulntrace"
uv run alembic upgrade head

repo=/absolute/path/to/a/local/python/repository
uv run vulntrace import "$repo" "$(git -C "$repo" rev-parse HEAD)"
uv run vulntrace inspect 1   # replace 1 with the returned snapshot_id
```

## Inspect and review dependencies

With the database URL still set, run `uv run alembic upgrade head` (also upgrades an
existing M1 database) and `uv run uvicorn vulntrace.api:app --host 127.0.0.1 --port 8000`.
Open <http://127.0.0.1:8000/> for the workspace. Open the latest comparison on Overview,
or select two revisions under Comparisons. The workspace supports ZIP intake,
invariant and mapping forms, review decisions, component search, dependency paths, cited
scanner findings, assessments and reports. `/docs` exposes the same domain API. Fonts and
workspace assets are served locally; no frontend build is required.

1. Get repository and snapshot IDs from `GET /api/snapshots`; choose component IDs from
   `GET /api/snapshots/{sid}/components`.
2. Create a requirement with `POST /api/repositories/{rid}/invariants`, e.g.
   `{"key":"account-login","category":"authentication","title":"Account requires authentication","description":"Requests to the account route require an authenticated session.","actor":"developer"}`.
3. Propose edges at `POST /api/snapshots/{sid}/mappings`. For middleware → route, send
   `dependency_id` (middleware), `dependent_id` (route), `actor` and `rationale`. For
   route → requirement, replace `dependent_id` with `invariant_id` and its exact `version`.
4. For each returned mapping ID, `POST /api/mappings/{mid}/reviews` with
   `{"expected_sequence":0,"status":"confirmed","actor":"reviewer","rationale":"Checked route registration at this commit"}`.
   To reject instead, use `rejected`. Each later decision requires the current sequence.
5. Click the middleware in the inspector. Each path lists the mapping IDs and review
   sequences used; selecting a hop opens its provenance. No confirmed path means only
   that none is recorded, not that the component has no security dependencies.

To reuse the configuration in new terminals, save `VULNTRACE_DB_PASSWORD` and
`VULNTRACE_DATABASE_URL` as `NAME=value` lines in the project root's gitignored `.env`
(restrict permissions to the owner). Compose and the application read this file;
exported variables take precedence. With this setup, start Docker Desktop, then run
`docker compose up -d --wait db` before migrations and Uvicorn.

## Compare commits and assess evidence

Run `uv sync --locked` and `uv run alembic upgrade head`, start the current API, then:

1. Import the two commits separately. Confirm baseline dependencies for each invariant
   revision, including a `test_candidate` and its implementation. Confirm target mappings
   where they are known. Use `POST /api/snapshots/{base}/impact/{target}` (no body) to see
   changed occurrences, both sides' witnesses, impacted revisions and candidate target tests.
2. For a **trusted external run**, execute one reviewed check in the environment that owns
   that run, for example `pytest tests/test_records.py::test_owner --junitxml=owner.xml`.
   Record its actual exit code, UTC execution time, commit ID and the SHA-256 identifying
   the runner environment (including dependency versions and external configuration).
3. Submit `POST /api/snapshots/{sid}/evidence` via `/docs`. Supply `git_commit`,
   `invariant_id`, `version`, `test_id`, `run_id`, `executed_at`, `actor`,
   `environment_digest`, `exit_code`, and the complete UTF-8 JUnit file as `report_xml`.
   The service verifies the testcase identity and determines the reported outcome.
4. `POST /api/snapshots/{base}/assess/{target}` with `{"environment_digest":"<64 lowercase hex characters>"}`
   evaluates the baseline and target observations. Set both IDs to the baseline to assess
   it in isolation. Each check names the evidence used and why it is stale, if applicable.
   A carried-forward pass is labelled `baseline_run`; only `target_run` means the report
   was imported against the target. Rerunning a check at the target requires target review.
5. From the snapshot inspector follow **Record history**. Retrieve any
   published record via its `/api/impact/{id}`, `/api/evidence/{id}` or `/api/assessments/{id}` URL.

For a reproducible demonstration without preparing mappings or running arbitrary downloaded
code, run the controlled `test_actual_results_remain_historical_and_target_relative` integration
test as described in `TESTING.md`.

## Run reviewed checks

Build the trusted runner from this project's `runner/` directory. The build needs network
access; execution uses a local image with networking disabled. Use actual imported **snapshot
IDs** in place of `BASE` and `TARGET`:

```sh
docker build -t vulntrace-pytest:m5 runner
uv run alembic upgrade head
uv run vulntrace verify BASE                 # baseline: all reviewed checks
uv run vulntrace verify TARGET --base BASE   # rerun checks for affected revisions only
```

Confirm the target test and implementation mappings before the selective run. A baseline
name match alone is listed under `blocked`. If nothing is affected, `checks` is empty and
no container starts. Otherwise the JSON result gives each exact test node, exit code,
outcome and evidence IDs, plus the batch ID and environment digest. Pass that digest to
the assessment endpoint above. CLI status is 0 for a completed pass or no work, 1 for
a completed assertion failure, and 2 for an incomplete batch (including blocked checks,
inconclusive results or runner errors). Command/DB errors have an `error` field on stderr.

Read the saved batch at `GET /api/verification-runs/{id}` or find its ID under
`GET /api/snapshots/{target}/history`. Each invocation is a new attempt; previous runs
and evidence remain accessible. The API can read runs; execution is a local CLI action.
For runner dependencies and supported tests, see [KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Investigate a repository and publish a report

For a first real-project evaluation, choose two known revisions of the same Python project.
Git imports preserve original commit IDs. Alternatively open **Import** and upload each ZIP
under the same collection name, or run:

```sh
uv run vulntrace import-zip service.zip --collection service
uv run vulntrace scan "$TARGET"
```

ZIP imports preserve member paths exactly: package the project **contents** at archive root.
The archive SHA-256 identifies the input; the returned synthetic Git commit identifies its
captured files, not an upstream release. Back up the managed Git store along with PostgreSQL.
It defaults to `~/.local/share/vulntrace/archives` (override with `VULNTRACE_ARCHIVE_DIR`).

Open the target snapshot and choose **Run static scan**. Each finding links to a line in the
stored source. For behavior such as ownership, map the implementation and a test that asserts
the requirement, run baseline/target verification, then choose **Assess this target**. Supply
the actual runner's environment digest. **Publish report** creates a permanent report in
**Reports** with a JSON download; the CLI equivalent is `uv run vulntrace report "$ASSESSMENT_ID"`.

**Model clients:** configure a stdio MCP server with command `uv`, arguments
`["--directory","/absolute/path/to/miniproj","run","--locked","vulntrace-mcp"]`, using the same
database configuration. Start with `list_snapshots` and `snapshot_records`, then use
`find_components`, `dependency_trace`, `scan_findings`, `source_excerpt`, `assessment_results`
or `test_observation`. Citation URLs resolve against the local API origin. For baseline-derived
evidence use the check's origin snapshot ID. VulnTrace does not contact a model provider.

`docker compose stop` preserves the data. Run Alembic from the project root. Cached artifacts include exact source bytes;
place the database under the same access controls as the original repository.

See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) for gates, [ARCHITECTURE.md](ARCHITECTURE.md)
for CLI/schema contracts, [DECISIONS.md](DECISIONS.md) for rationale, [TESTING.md](TESTING.md)
for checks, and [KNOWN_ISSUES.md](KNOWN_ISSUES.md) for coverage limits.
