# Verification record

Startup fix: with a project-local `.env`, Compose PostgreSQL reached healthy,
`uv run alembic upgrade head` reached `0002_graph`, and a live Uvicorn process
on port 8000 served `/api/snapshots` with HTTP 200. Full suite: 7 passed in 8.31s.

## Reproduce

Run from the project root after `uv sync --locked --python 3.12`.

```sh
# Fast syntax-index checks (no database).
uv run --locked pytest tests/unit -q

# Full suite with a temporary PostgreSQL cluster.
# Requires initdb and pg_ctl on PATH. Run as an ordinary user.
sh scripts/test-postgres.sh -q
```

Alternatively set `VULNTRACE_TEST_DATABASE_URL` to a dedicated PostgreSQL test database
(`postgresql+psycopg://...`) and run `uv run --locked pytest -q`. The integration fixture
creates a random schema, applies Alembic from empty, runs the installed CLI and drops
only that schema. The role must be able to create schemas. Without this variable the
integration test is **skipped**, not passed.

## Milestone 1 results

- `sh scripts/test-postgres.sh -q`: **4 passed in 3.39s**, none skipped, on macOS arm64,
  CPython 3.12.16 and PostgreSQL 16.2. Server binaries for this run came from the optional
  `pgserver==0.1.4` wheel; it is not an application dependency. This historical PostgreSQL
  build was used only for the disposable test. The script shut down its private cluster.
- Three unit tests covered aliased constructors, annotated router bindings, nested functions,
  declared routes, unresolved/dynamic decorators, parse errors and a declared source encoding.
- One integration test created two Git commits, indexed both despite subsequent dirty edits,
  checked their route locations and tree IDs, identified a test candidate, read historical
  source bytes from PostgreSQL, verified blob reuse and reimport identity, checked a skipped
  symlink and an import-time sentinel. It also checked unknown IDs, symbolic revision rejection
  and oversized source rejection without publishing another snapshot.
- `VULNTRACE_DB_PASSWORD=local-config-test docker compose config --quiet`: exit 0.
  Docker startup was not tested. These checks verify the **indexer**, not the security
  properties of an imported application.

## Milestone 2 results

- Before M2 changes: `sh scripts/test-postgres.sh -q` — **4 passed in 3.20s**.
- Final full suite: `sh scripts/test-postgres.sh -q` — **7 passed in 7.04s**;
  no skips or warnings. Real temporary PostgreSQL 16.2, locked dependencies and
  FastAPI TestClient. An intermediate run reported a deprecation warning for the older
  HTTP test client; the final run used Starlette's supported `httpx2` adapter.
- `tests/integration/test_graph.py` commits `tests/fixtures/shared_controls/service.py` to
  a temporary Git repository and uses actual indexed occurrences. It checks that shared
  middleware reaches **account-login v1** and **settings-login v1**, not **own-record v1**.
  The ownership component independently reaches **own-record v1**. The test asserts
  path contents, pending/rejected exclusion, review history, stale writes, revision
  pinning, cycle termination, shortest paths and rendered inspector responses.
- Scope/validation checks cover the remaining categories, cross-repository/snapshot
  references, forbidden self-links and attempts to submit a preconfirmed proposal.
- Migration test populates `0001_index`, upgrades it, verifies identical M1 CLI backing
  data and snapshot ID on reimport, then reads new component handles through the API.
  These tests exercise in-process HTTP and PostgreSQL; they do not execute the fixture
  application, establish security guarantees or simulate a browser session.

## Milestones 3 and 4

`tests/integration/test_assurance.py` exercises the public FastAPI endpoints with temporary
Git worktrees, actual commits and per-test PostgreSQL schemas. To run only the central
scenario: `sh scripts/test-postgres.sh -q tests/integration/test_assurance.py -k actual_results`.

| Gate | Actual result |
|---|---|
| Baseline before M3, disposable PostgreSQL | 7 passed in 5.08s |
| M3 comparison gate before adding evidence | 8 passed in 6.10s |
| Final `sh scripts/test-postgres.sh -q`, PostgreSQL 16.2 | **15 passed in 16.90s**, none skipped |
| Final `pytest -q tests/integration/test_assurance.py` with `VULNTRACE_TEST_DATABASE_URL` pointing at Compose PostgreSQL 16.16 | **8 passed in 12.74s**, isolated schemas |
| Local Compose DB migration and live HTTP smoke | Alembic `0004_evidence (head)`; temporary Uvicorn exposed the impact, evidence and assessment POST routes; `GET /api/snapshots` returned 200 |

Observed in the controlled run:

- Pytest actually executed two reviewed checks against baseline source. Both JUnit
  artifacts recorded passes. A comment edit preserved both results. A changed ownership
  check produced a stale ownership assessment while login retained applicable evidence.
- A fresh Pytest execution against the changed fixture returned a failing ownership
  assertion. Importing it produced `failed` only for ownership. Original evidence and
  published baseline/stale assessments remained readable and unchanged. A real skipped
  test with exit code 0 was classified `inconclusive`; a missing result was `unverified`.
- Other checks covered transitive shared-control impact, target-only reviews, rename
  and ambiguity, invalid Python, fixture scope, runner digest mismatch, cross-repository
  rejection, idempotent publication, conflicting imports, mismatched tests/commits,
  unsafe XML, target rejection, superseded evidence and DB-level immutability.
- An isolated M2 schema containing approved edges was upgraded; reviews survived and
  their IDs appeared in M3 witnesses. The real development DB was migrated without
  inserting demo repositories or results. An existing Uvicorn on port 8000 was left running.

The nested Pytest subprocesses execute **only test-authored fixture code**. There is
no sandbox runner or automatic execution of imported repositories in M3/M4.

## Milestone 5: isolated selective verification

With a Linux Docker engine (the isolation fixture checks cgroup v2 limits) and local
PostgreSQL server binaries, run:

```sh
docker build -t vulntrace-pytest:m5 runner
VULNTRACE_TEST_RUNNER=1 sh scripts/test-postgres.sh -q
```

**18 passed in 26.14s**, none skipped, on the disposable PostgreSQL cluster with real Docker
containers. The local Compose database upgraded to `0005_verification (head)`. Without
`VULNTRACE_TEST_RUNNER=1` the three Docker acceptance tests skip; with it, an unavailable
runner fails the tests. The fixtures only execute locally written test repositories.

- Baseline: two reviewed checks passed. Comment-only target: zero checks selected. Changed
  ownership target: blocked before review, then exactly `test_controls.py::test_owner`
  executed and failed, even though the dirty worktree had been restored to the passing
  implementation. M4 assessed ownership as failed and unrelated login as verified.
- The in-container fixture observed UID 65534, a read-only root, no IPv4 route, no Docker
  socket, no `.git` or untracked sentinel, no host secret variables, no-new-privileges,
  and the configured cgroup memory/PID limits.
- A runtime exception returned exit 1 but produced inconclusive evidence; a wall-clock
  timeout and missing image produced infrastructure errors with no evidence. A shared
  node executed once; withdrawing one review during execution blocked only that association.
  Original run records remained readable, and a database delete of a published run failed.
- The three M5 tests also passed against isolated schemas in Compose PostgreSQL 16.16
  (12.85s). No `vulntrace-` check containers remained after the run.

## Milestones 6–7 and frontend

**28 passed in 40.91s**, none skipped, including actual PostgreSQL migrations, the offline
Docker runner, Ruff 0.17.7, an MCP stdio client/server and headless Microsoft Edge. Reproduce
with the M5 runner image built and `initdb`/`pg_ctl` on PATH:

```sh
VULNTRACE_TEST_BROWSER="/path/to/Chrome-or-Edge-executable" \
VULNTRACE_TEST_RUNNER=1 sh scripts/test-postgres.sh -q
```

- `tests/integration/test_investigation.py`: two ZIP versions in one collection; real baseline
  passes and one isolated target ownership failure. The unrelated control retained baseline
  evidence. An independently detected undefined name linked to stored source, never changed
  the assessment, and appeared in a new published report. Earlier reports stayed unchanged.
- Tested scanner repetition, syntax diagnostics, out-of-scope source/scan IDs, immutable
  content identity across ZIP order, traversal, special modes, collisions and oversized
  entries. The MCP SDK negotiated stdio, listed only read-only tools, discovered snapshots
  and components, and retrieved findings and source. No hosted model inference was tested.
- Browser test uses an isolated schema and archive store: upload, definition, proposal,
  confirmation, graph trace, scan, source citation, assessment and publication. With no test
  evidence the invariant remained **unverified**. Six populated/empty views had no horizontal
  overflow at widths 320, 390, 768, 1024 and 1440. No uncaught page errors.
- All **10** new intake/investigation/report/browser tests also passed in **10.73s** using
  isolated schemas on Compose PostgreSQL 16.16 with the Docker and browser gates enabled.
- Developer DB upgraded to `0007_reports (head)`. Built and inspected the wheel for templates,
  fonts, scripts and motion assets. These results do not measure detection rates in real projects.

### TasteSkill design check

**GATE: OPEN 9 (rounds used up)**; no waivers. Software workspace, stone/blueprint palette,
Host Grotesk and JetBrains Mono, split hero, local diagram and iris transition. Technical
copy uses the actual source, review and evidence terms. No invented users, findings, counts
or testimonials. Screenshots checked at 1440 and 390; layout measurements also at 1024, 820
and 768. The first section fit the viewport at all five sizes.

Remaining visual findings: text-only empty register; compact footer height; compact register
height; register/footer sharing a screen; nav's first box alignment; hero wrapper structure;
skip-link alignment; split column position; and right-aligned footer link. These are open design
checks, not waived passes. Performance at 1440/390: zero FAIL, one font-weight-in-bytes WARN
at each width (263 KiB of fonts), zero broken requests and median layout shift 0.000.

## External evaluation: Requests TLS verification

Ground truth: [CVE-2024-35195](https://github.com/advisories/GHSA-9wx4-h78v-vm56).
Imported unmodified upstream Git commits and ran the existing six-rule profile. No rules
were tuned. IDs below refer to the local evaluation database.

| Requests release | Commit | Snapshot / scan | Python files scanned / skipped | Findings |
|---|---|---|---|---|
| 2.31.0 (affected) | `147c8511ddbfa5e8f71bbf5c18ede0c4ceb3bba4` | 1 / 2 | 35 / 0 | 0 |
| 2.32.0 (first fixed for this advisory) | `d6ebc4a2f1f68b7e355fb7e4dd5ffc0845547f9f` | 2 / 1 | 36 / 0 | 0 |

Repeating the scans returned the same records. Neither release had behavioral test evidence
in this evaluation. The scanner missed the affected version; the clean result on the fixed
version does not verify the fix.

Positive control: imported the unmodified `examples/requests-ssl-verify-disabled.py` fixture
from PyCQA/bandit commit `36fd65054fc8864b4037d0918904f9331512feb5` as snapshot 3.
Bandit's functional test expects 18 high-severity observations. VulnTrace scan 5 flagged
all 18 explicit `verify=False` calls with S501 and none of the 16 `verify=True` calls.
All 18 citations resolved to the stored fixture and matched its source digest.
This measures one explicit pattern, not general vulnerability detection accuracy.

After adding the offline advisory check (profile `python-review-v2`), rerunning these
same snapshots produced scans 6, 7 and 8. Scan 6 matched CVE-2024-35195 at
`requests/__version__.py:8` in 2.31.0; scan 7 had zero findings in 2.32.0;
scan 8 retained all 18 S501 observations. No files were skipped. Original scan
records 1, 2 and 5 remained readable with their original results. Full suite with
PostgreSQL, Docker and Edge enabled: **29 passed in 44.49s**.

## React investigation workspace

Full Python suite: **29 passed in 44.51s**, with Compose PostgreSQL, Edge and Docker
enabled. The expanded ownership acceptance test opened a real comparison in a browser:
before target execution, only the baseline had a passing observation. After target
execution, the reviewer could follow the changed component to the ownership requirement,
open its target evidence, and read the failed JUnit diagnostic. The ZIP/review/publication
browser test also followed search results and reopened a report from investigation history.

TypeScript, Vite production build, ESLint and **7 frontend tests** passed. Tests include
bounded rendering of a synthetic 1,981-change report, direction/depth/cycle handling,
rejected and pending edges excluded from security traversal, historical review sequences
and files without declarations. Eight live workspace routes were opened at 320, 390,
768, 1280 and 1440 pixels with no page exceptions or document-level horizontal overflow.

TasteSkill desktop renders inspected: Overview, Requests comparison and dependency graph.
The operator Overview visual gate returned **FAIL 27** (round 1; no waivers). Remaining
categories: hero fill/screen, section height/structure, container edges, grid and row
alignment, multiple headings, heading scale, flush spacing, split pair, button styles,
headline, navigation, text-only/no visual and missing motion moment. The compact sidebar
workspace intentionally does not meet full-screen marketing-page composition rules.
This is not a visual gate pass or a WCAG certification.

## Structural graph and comparison workflow (`0009_web_runs`)

- Full suite on isolated PostgreSQL schemas, with `VULNTRACE_TEST_RUNNER=1` and
  `VULNTRACE_TEST_BROWSER` pointing to Edge: **31 passed in 43.09s**, no skips.
  The ownership fixture checks the source diff, retained import, append-only notes,
  idempotent web launch, origin-specific evidence export and graph → JUnit navigation.
  The browser saves a note by keyboard. The Git test reads the parent and subject
  and reimports a pinned local commit within the configured root.
- `frontend`: **7 tests passed**, TypeScript, lint and production build succeeded.
  Backend selected Ruff rules passed. Development DB migrated to `0009_web_runs`.
- Live Requests snapshot #2: 492 direct class memberships, 267 local import references
  and 49 same-module call sites. These are static counts; no Requests test run is
  implied. Checked the comparison, single-snapshot graph and impact graph at 320,
  390, 768, 1024 and 1440 px. All 15 combinations opened a structural change table
  or inspected an import edge without a page exception or document-level overflow.
- TasteSkill's comparison gate reports **FAIL 32**. It flags scrollable source and
  tree regions as overlapping, as well as alignment, button styles and landing-page
  composition rules. Functional browser checks are separate from this visual gate.

## Cross-module calls, observed dispatch and move detection

- **34 Python tests passed in 52.51s**, with isolated PostgreSQL schemas, the rebuilt
  offline Docker runner and headless Edge enabled. **7 frontend tests passed**;
  TypeScript, lint and the production build succeeded.
- The ownership fixture calls `policy.check()` through an interface. The test verifies
  the resolved `invoke → Ownership.check` edge, the absence of `invoke → Policy.check`,
  and the graph inspector's link to the test that actually ran. Static tests cover
  dotted imports, aliases, local imports, re-exports, and shadowed names.
- Comparison tests cover an edited file moved to a different path, a symbol renamed in
  place, an edited symbol moved between existing files, and duplicate-content candidates
  left unpaired. The paired diff and retained call relationship cite both original paths.
- In the live workspace, regenerating Requests comparison #1 created **comparison #2**
  and preserved #1's digest. #2 pairs **17 files** and **575 moved symbols**. Snapshot
  #2 has **327 static cross-module call sites**; this is not runtime evidence for Requests.
  Verified the old/new adapters diff and selected a cross-module edge on desktop and
  mobile. All ten graph/comparison checks at 320–1440 px had no document overflow or JS errors.

## Candidate finding review

With the `0011_backfill_candidates` migration and the scan review UI, **37 Python tests
passed in 56.45s** with PostgreSQL, Docker and Edge enabled. The browser test opens a
scan candidate, records an unresolved decision, rejects a stale submission from a
second tab, and then records a confirmed decision. It follows the earlier decision
from Investigation history and reopens the original source citation; the requirement
without behavioral evidence still publishes as unverified. The finding page is
included in the 320–1440 px overflow checks. All **7 frontend tests**, TypeScript,
lint and the production build passed.

## Mixed-language repositories

With schema `0012_scan_analyzers`, **42 backend tests passed** with PostgreSQL, Docker and
Edge enabled. All **7 frontend tests**, type checking, lint and the production build passed.
`tests/integration/test_polyglot.py` exercises both intake paths:

- A mixed ZIP contains Python, JS, TS, TSX and Go, plus malformed source. Assertions check
  declaration names, an exact relative import, skipped files, scan deduplication and the
  originating analyzer and source digest of each candidate.
- Two Git commits change a Go receiver method. A reviewed `TestPolicy` accepts matching
  single-case JUnit fixtures and rejects the wrong path. The local runner explicitly blocks
  that test. The target comparison identifies the changed method and the earlier result
  becomes stale. These fixtures test evidence ingestion, not Go test execution.
