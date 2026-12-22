# VulnTrace: source code security review

## Showcase: verify a sign-in logging fix

Can a status board keep a useful sign-in audit trail without logging the password? This branch ships the application. The [main branch](https://github.com/ecube-09/vulntrace-audit-showcase) contains the sample and its test. `PY-CREDENTIAL-LOG` links the `password` parameter in `audit.py` to the `logging.info` call. The rule runs during normal GitHub, ZIP and CLI scans; no model is required.

### Reproduce the demo from a fresh clone

Use Git, [uv](https://docs.astral.sh/uv/), Docker with Compose, and a macOS/Linux shell. Start Docker, then run:

```sh
git clone --branch showcase https://github.com/ecube-09/vulntrace-audit-showcase.git
cd vulntrace-audit-showcase
uv sync --locked --python 3.12
```

On first setup, save a database password in the fresh clone’s ignored `.env` file:

```sh
(umask 077; set -C; password=$(openssl rand -hex 24) && printf '%s\n' \
  "VULNTRACE_DB_PASSWORD=$password" \
  "VULNTRACE_DATABASE_URL=postgresql+psycopg://vulntrace:$password@127.0.0.1:55432/vulntrace" > .env)
```

Keep `.env` for subsequent runs. From the application root:

```sh
docker compose up -d --wait db
uv run --locked alembic upgrade head
docker build -t vulntrace-pytest:m5 runner
uv run --locked python scripts/showcase_status_board.py
uv run --locked uvicorn vulntrace.api:app --host 127.0.0.1 --port 8018
```

Open <http://127.0.0.1:8018/>. Use the two `/scans/…` paths printed by the script; IDs depend on your database. Expect **5 findings + a failed test**, then **4 findings + a passed test**. The first failure is the expected result for the original logging call. The demo does not require Ollama or a frontend build.

The script imports the published [original](https://github.com/ecube-09/vulntrace-audit-showcase/commit/ad63179a8a6c7bb0e726069187cb40fde3fca951) and [fixed](https://github.com/ecube-09/vulntrace-audit-showcase/commit/90207487563f37ae6546bc1c9f22aa555391b90e) Git commits from this clone, sets up demo requirement mappings and runs the same test against each revision. Use a full Git clone so both commits are available. It prints workspace paths for each scan, the Docker test evidence, the fix diff and the published reports. Rerunning reuses the snapshots and records new test executions.

| What to open | What to demonstrate |
|---|---|
| Original scan → `PY-CREDENTIAL-LOG` | Follow the parameter and call citations. This is source evidence that a value is passed to logging. |
| Original scan → **Test evidence** | With INFO logging enabled, an ordinary sign-in emitted the synthetic credential. Read the failing assertion. |
| Fixed scan → **Inspect the change**, then **Test evidence** | Only the logging call changed. The same test still requires the account in the event and now passes the credential-absence assertion. |
| Fixed scan → findings | The logging finding disappeared. The four unrelated rule observations remain open for review. |

The Python rule recognizes specific credential parameter names passed as positional arguments to standard module-level logging calls, directly or via one plain local copy, in a function’s straight-line prefix. It does not follow wrappers, branches or arbitrary expressions. The test result covers the exercised sign-in path under the recorded configuration.

## Mini-project scope and current limits

For a second demo, scan the [Reading room](https://github.com/ecube-09/vulntrace-reading-room). Open `JS-CLIENT-PASSWORD` for the client-side comparison and server-side remediation. Then scan its [fixed ZIP](https://github.com/ecube-09/vulntrace-reading-room/archive/refs/heads/fixed.zip). The rule checks nonempty quoted strings assigned to password-named variables or compared to password-named identifiers/properties in JS/TS. It uses `public`, `static`, `frontend` or `client` directory segments or a `"use client"` directive as browser indicators; it does not reconstruct bundles or inspect inline HTML scripts.

The synopsis asks for a reproducible review of candidate findings on an authorized repository snapshot. A reviewer should be able to follow each observation back to the original file, see the available evidence and uncertainty, record a decision and export the result. Revision comparisons and requirement tests provide additional evidence.

| Stage | What the current prototype provides |
|---|---|
| Capture | Git commits or managed ZIP snapshots with source locations and digests across the four languages below. |
| Static analysis | A limited set of diagnostics. Some report ordinary code errors. A match alone cannot establish a vulnerability. |
| Investigation | Source citations, structural relationships, read-only model tools and local semantic lookup of review guidance. Repository-wide semantic search and autonomous vulnerability investigation remain outside this implementation. |
| Review | Open `/scans/{id}` for totals and skipped files. Follow a finding to inspect its original record and rule-based suggested action. Severity comes from the scanner. Evidence confidence remains unscored. |
| Export | **Download review report (JSON)** or use `GET /api/scans/{id}/export`. The report includes scan metadata, all candidates in ordinal order and their latest decisions. The digest identifies the saved scan. Decisions can change between exports. Treat diagnostics and reviewer notes as confidential. |

Pending means nobody has reviewed a candidate. Unresolved means a reviewer recorded uncertainty. A rejected observation is a review decision. Counting rejections alone cannot measure scanner accuracy.

For the synopsis evaluation, use independently labelled cases and record missed cases as well as reported ones. Compare each completed stage on the same cases. Report unresolved cases separately, disclose the denominator for location accuracy and record elapsed time and resource use. The examples below do not establish precision, recall, F1 or a speed improvement.

### Synthetic vulnerability detection benchmark

Run `python scripts/benchmark_detection.py` in the project environment. The [results](detection-benchmark.json) record each alert, source line, label and tool version. The [fixture script](scripts/benchmark_detection.py) parses 16 vulnerable/patched pairs and four benign controls without running sample code.

| Samples | True positives | True negatives | False positives | Misses | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| All 36 snippets | 12 | 17 | 3 | 4 | 80.6% | 80% | 75% | 77.4% |
| 32 paired snippets only | 12 | 16 | 0 | 4 | 87.5% | 100% | 75% | 85.7% |

Each language has three pairs targeting existing rules and one pair testing weak randomness for secret tokens. Each missed its token example. All ordinary patches were clear. The extra controls test whether an alert implies a vulnerability. Constant arithmetic in JavaScript and TypeScript and an unrelated Go display struct drew alerts. A Python string containing sample text stayed clear.

Labels assume untrusted parser inputs, TLS configurations used for connections, and tokens intended to be secret. A correct positive requires the expected diagnostic. Any alert on a negative counts as a false positive for this vulnerability task, even if useful as a review prompt. Out-of-profile samples have no assigned diagnostic and the benchmark stops for manual classification if they produce alerts.

This small hand-written set repeats related patterns across languages. Its scores depend on the case mix and cannot predict accuracy in production. The benchmark uses VulnTrace's production Ruff subprocess for Python and Tree-sitter diagnostics for the other languages. It excludes ingestion, database storage, advisory matching and model assistance.

The Windows rerun reproduced every result from commit `b3e2de5`, which used a direct Ruff stdin workaround. The pipe fix restored execution and left the classification results unchanged. Python scored 8/9 and each other language scored 7/9, including the extra controls.

### Local review assistant

Open a finding, enter a review question and choose **Ask locally**. Download the brief to retain the question, recorded status, source citation, missing metadata, suggested reading and activity record.

The assistant makes one request to Ollama on loopback port 11434 with the locally installed `qwen2.5:1.5b` model. It sends the typed question and nine built-in guidance entries. Keep confidential content out of the question. The app reads snapshot metadata separately and excludes source, findings and review notes from the prompt. The downloaded brief may contain private metadata.

Qwen chooses a topic ID or abstains. Only built-in guidance is displayed. The recorded decision and its explanation come from the database status. The model has no tools or write access. Limits include one active generation per process, 180 question characters, 32 generated tokens and a 15-second socket timeout. Busy, unavailable or invalid responses trigger a labelled keyword fallback.

### Review guidance benchmark

Run `python scripts/benchmark_review.py` in the project environment. [Recorded results](review-benchmark.json) cover 18 synthetic review questions and two unrelated controls. Exact accuracy includes correct abstentions. Micro precision, recall and F1 cover the nine help topics. Selecting the wrong topic counts as both a false positive and a miss.

| Method | Exact accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Keyword overlap | 14/20 | 75.0% | 66.7% | 70.6% |
| Local Qwen | 18/20 | 89.5% | 94.4% | 91.9% |

All 20 requests reached the local model. Median elapsed time was 523.5 ms and total generated tokens were 144. One unresolved case matched rejection and one unrelated cooking question matched history. These are small, author-written tests of guidance retrieval. They provide no estimate of vulnerability detection rates.

## What the project is supposed to do

Open `/` and paste a public GitHub repository URL to scan its default branch, or upload a source ZIP to work offline. Neither option requires a previous revision. From the rule scan, select **Run local model review** to examine the indexed code independently of rule matches. This first model pass looks for object-authorization concerns and sensitive logging. The comparison and assurance workspace remains available at `/overview`.

The optional model pass requires Ollama on `127.0.0.1:11434` and installed local weights (`ollama pull qwen2.5:7b`). It uses the [structured output API](https://docs.ollama.com/capabilities/structured-outputs), not a hosted fallback. Each accepted suggestion must quote lines from the source packet the model received. Inspect the candidate’s reasoning and suggested fix before accepting it. Reviewed line ranges and incomplete coverage are recorded; files in separate packets are not reasoned over together.

For example, changing an ownership check is a reason to revisit the requirement “a user can access only their own record.” The change alone does not show that another user can access the record. A reviewer can follow the dependency to the test, run it against the target, and inspect the assertion that passed or failed. If nobody has reviewed the dependency or executed the check, the workspace shows what is missing.

## What it has achieved

All seven original delivery milestones are implemented: snapshot indexing, reviewed dependencies, change impact, evidence assessment, isolated verification, static investigation, and integrated reporting. A single snapshot can now contain Python, JavaScript, TypeScript and Go. Components in different languages can be linked to the same requirement.

| Source | Indexed examples | Static checks and test support |
|---|---|---|
| Python (`.py`) | Imports, functions, classes, FastAPI routes, pytest candidates | Ruff and the Requests advisory; local pytest execution, runtime dispatch and trusted JUnit import |
| JavaScript / TypeScript (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`) | ES imports, functions, named arrow-function bindings, classes, methods, TS types, literal `test` and `it` calls | Flags direct `eval` calls for review; trusted single-case JUnit import |
| Go (`.go`) | Imports, types, functions, receiver-qualified methods, `Test…` candidates in `_test.go` files | Flags literal `InsecureSkipVerify: true` fields for review; trusted single-case JUnit import |

Import a Git commit or ZIP as before; the path selects the parser and no project toolchain is executed during intake. After upgrading, reimport **both** revisions to compare them with the new index. Old snapshots and their evidence remain accessible under their original IDs.

| Demonstration | Recorded result | What it establishes |
|---|---|---|
| Controlled ownership regression | Two reviewed checks passed on the baseline. After the ownership implementation changed, the selective target run executed the ownership test and recorded its failed assertion. The unrelated control retained applicable baseline evidence. | The workflow distinguishes a new target failure, a carried-forward pass, and a target that has not yet been tested. A reviewer can trace the failure from the changed component to its JUnit diagnostic. |
| Actual method dispatch | In a reviewed Docker test, the graph recorded `invoke → Ownership.check`; it did not report the base-class `Policy.check` as the method that ran. | A reviewer can inspect the implementation called during a particular test, separately from calls inferred from source. |
| Upstream Requests 2.31.0 → 2.32.0 | Comparison #2 paired **17 moved files** and **575 moved symbols**. The target graph resolved **327 static cross-module call sites**. Comparison #1 retained its original digest. | The workspace can follow a real package relocation, open both original source paths, and preserve an older analysis. No behavioral test of Requests was recorded in this evaluation. |
| Scanner evaluation | The original six-rule scan missed CVE-2024-35195. An added offline advisory check flagged the declared affected Requests version in 2.31.0 and produced no match in 2.32.0. On a separate Bandit fixture, the scanner flagged all 18 explicit `verify=False` calls and none of the 16 `verify=True` calls. | The version check recognizes affected package metadata; it does not verify the TLS behavior or prove a downstream fix. Historical scans remain readable. |

The mixed-language test suite covers indexing, scans, review, JUnit import and evidence invalidation with PostgreSQL. The original Python evaluation also exercised Docker verification and headless Edge. See [the verification record](TESTING.md) for commands and results.

## How an investigation works

### 1. Capture revisions and inspect their source

- **Local Git:** Import a worktree and a full commit ID. VulnTrace reads the named Git tree, independently of dirty or untracked files. Repository, commit and indexer version identify a snapshot; importing the same revision with the same indexer returns the existing snapshot.
- **ZIP:** Upload an archive or import it from the CLI. Versions of one project use the same collection name. VulnTrace records the archive digest and creates a managed Git commit for the captured files. That synthetic commit identifies the capture, not an upstream release.
- **Index:** Python uses the host AST parser. JavaScript, TypeScript, TSX and Go use pinned offline Tree-sitter grammars and require UTF-8. Each indexed occurrence has a snapshot-local ID, qualified name and source location. Malformed files retain their bytes and an index diagnostic.
- **Inspect:** Browse the file tree, select a declaration, read a source excerpt, expand the surrounding lines, or open a citation pinned to the snapshot. Exact source bytes and file digests are retained. Commit subjects and parents are available when the corresponding local Git objects are still readable.

### 2. Define requirements and review dependencies

A security requirement (called an *invariant* in the API) has a stable repository key and numbered revisions. Supported categories are authentication, role-based authorization, resource ownership and multi-tenant isolation. Revising the wording creates a new version; existing reviews continue to refer to the version they reviewed.

A reviewer proposes a link from a concrete component to another component or to a specific requirement revision. For example, a shared authentication function can support several routes, and those routes can support different requirements. A test can also be linked to the requirement it checks. Proposals begin **pending**. Confirmation and rejection record the operator-supplied name, time, rationale and decision sequence. A stale edit cannot silently replace a newer decision.

### 3. Read the dependency graph

The graph puts three kinds of relationships in one workspace. Their direction and meaning differ:

| Relationship | How VulnTrace obtains it | How to read it |
|---|---|---|
| **Source structure** | File and class membership, local imports, and statically resolvable calls within and across modules, including aliases, relative imports and explicit re-exports. | A call points from caller to possible callee and links to source. It does not establish that the call ran. |
| **Observed dispatch** | The Docker runner profiles Python calls during the selected pytest case and resolves caller and callee to occurrences in that snapshot. | Selecting a run shows the call site, callee, event count and test. Capture is limited to the test thread and call phase, with up to 256 distinct sites per test. Older runs without traces say so. |
| **Reviewed security dependency** | An operator confirms a dependency → dependent mapping for this snapshot. | **Trace security impact** follows only confirmed mappings. It returns a deterministic path to each reachable requirement revision, with the mapping ID and review sequence for every hop. Cycles terminate. |

Reviewers can search and filter nodes and relationships, inspect either endpoint, choose traversal depth, zoom or fit the diagram, and use a keyboard-accessible structured view. Findings and test observations link back to source, scan or evidence records. In a saved comparison, the impact graph can switch between baseline and target and show the paths recorded at comparison time.

### 4. Compare the baseline and target

Comparisons use snapshots from the same repository and indexer version. VulnTrace compares parsed declarations rather than line numbers alone: shifting a function down a few lines need not count as an implementation change. It considers containing scope, module context and relevant test helpers. Non-Python runtime inputs and pytest fixture files can also broaden the set of requirements that need rechecking; unavailable inputs are marked unknown.

**Moves and renames:** Unique identical bytes or distinctive shared source lines can pair a removed file with an added file, even when the file was also edited. Symbols can be paired by their declaration in a matched file, by a unique syntax tree with the declaration name removed, or by similar statements with a matching signature. The inspector shows the match basis and both original identities. Ambiguous candidates stay separate. A match never transfers a review or a test result to the target.

The comparison workspace provides a filterable changed-file and symbol tree, bounded file diffs, side-by-side source citations, structural relationship changes, affected requirement revisions, and per-origin evidence. Deleted components retain their baseline paths. A matched baseline test is a **target candidate** until the target dependencies are reviewed. Comparisons made before move detection can be regenerated as new records without rewriting the originals.

### 5. Scan source and run reviewed tests

**Static scanning** runs a fixed Ruff profile (`F821`, `F823`, `B006`, `B012`, `S501`, `S506`), the Python credential logging check, parser diagnostics and the offline Requests advisory check. A saved scan identifies its snapshot, scanner version, rules, skipped files and cited findings. A finding can direct a reviewer to a line; it does not change a requirement’s assurance state.

Open **Review finding** on a scan to inspect a candidate’s source, analyzer record and decision history. Candidates start pending. A reviewer can mark one **confirmed**, **rejected** or **unresolved** and record a rationale. Later decisions append to the same candidate; if someone else has reviewed it since the page was opened, reload before deciding again. The **finding review** filter in Investigation history links back to each decision. Reviews do not change the original scan or a published assurance report.

**Behavioral verification** runs reviewed pytest cases. A baseline run considers all reviewed checks; a selective target run considers checks for affected requirement revisions. Shared tests execute once per batch. Missing candidates, ambiguous matches and missing target reviews are reported as blocked. If there is no work, no container starts.

Each selected test runs in a fresh Linux Docker container using files from the committed tree. The runner uses a local image, a non-root user, a read-only root filesystem, no host bind mounts or network, and resource and time limits. The run records the snapshot, image/environment digest, selected test, exit code, outcome and available evidence IDs. Reviews are checked again before publication. A timeout or missing image produces a diagnostic, not a failed security assertion.

Runs can start from the CLI or, when explicitly enabled, from the local workspace after confirmation. The web launcher accepts one batch at a time and uses a request ID to prevent a retry from executing it twice. A trusted external runner can instead submit a single-case JUnit artifact with the exact commit, test, requirement revision, execution time, exit code and environment digest. VulnTrace validates the artifact and derives its outcome rather than accepting a typed-in pass/fail flag.

For JavaScript, TypeScript and Go, submit results from your own test toolchain to `POST /api/snapshots/{sid}/evidence`. Configure the reporter to emit one `testsuite` with `tests`, `errors`, `skipped` and `failures` counts. Its `testcase` must have `file` equal to the repository-relative path and `name` equal to the unique indexed test name. A pass requires exit code 0; an assertion failure requires exit code 1 and `<failure type="AssertionError">`. Other failures remain inconclusive. VulnTrace does not run npm scripts or `go test`.

### 6. Assess the evidence and publish a report

An **observation** records what happened at its origin. An **assessment** answers whether that observation supports a particular target and environment. VulnTrace checks dependency identities and fingerprints, review history, runtime inputs and environment digests. It prefers a target observation for a check; if baseline evidence is applicable, it explicitly labels the basis `baseline_run`. A later assessment can find evidence stale without altering the original result.

| Assessment state | Meaning for the reviewed requirement |
|---|---|
| `verified` | All required checks have applicable passing evidence. |
| `failed` | An applicable check recorded an assertion failure. |
| `inconclusive` | An applicable result, such as a skip or test error, did not establish pass or assertion failure. |
| `stale` | Evidence exists, but its inputs, dependencies, reviews or environment no longer support this target. The assessment gives the reasons. |
| `unverified` | Required evidence is missing, or no check establishes the requirement. |

Where check states differ, the requirement summary uses this precedence: `failed`, `inconclusive`, `stale`, `unverified`, `verified`. The individual check records remain available.

There are three useful ways to share the investigation:

- **Saved comparison:** Its change analysis and reviewed paths are fixed. Reopening its workspace also shows evidence *currently* recorded at each origin, including later runs.
- **Investigation export:** Download JSON containing the saved comparison, append-only reviewer notes, origin-specific observations, scans and related report references as of export. Notes are commentary, not verification evidence.
- **Published assurance report:** Freeze a saved assessment with the evidence, scans, runs, impact and ZIP provenance available at publication. Reopen it as HTML or download its JSON. Publishing after new records arrive can produce a new report; the previous publication remains intact.

## Where to use it

| Workspace area | Main task |
|---|---|
| **Overview** | Open the latest comparison; find pending mapping reviews, runs needing attention and recent activity. |
| **Repositories** | Browse captured revisions, metadata, file trees, declarations and source. Intake accepts ZIPs and optionally pinned commits under a configured local Git root. |
| **Comparisons** | Choose revisions, inspect changes and moves, trace affected requirements, compare evidence, add notes and export. |
| **Dependency graph** | Browse source relationships, inspect a run’s dispatch, or trace reviewed security dependencies. |
| **Requirements** | Inspect versioned definitions, linked components, tests and mapping decisions; use the snapshot inspector to propose and review changes. |
| **Verification** | Inspect runs, blocked checks, assessments, evidence provenance and JUnit diagnostics; launch a reviewed run when enabled. |
| **Investigation history** | Filter recorded activity and reopen its originating snapshot, comparison, review, note, run, observation, scan, assessment or report. |

Global search covers repositories, snapshots, files, indexed symbols, requirements, comparisons and reports. The local evaluation workspace uses [port 8018](http://127.0.0.1:8018/); its [Requests comparison](http://127.0.0.1:8018/comparisons?impact=2) and [target graph](http://127.0.0.1:8018/graph?sid=2) require that evaluation database. IDs will differ in a fresh installation.

## Architecture and operator interfaces

**PostgreSQL** is the source of record for snapshots, content-addressed source, declarations, reviews, comparisons, scans, runs, evidence, assessments, notes and publications. **FastAPI** exposes these records over HTTP; the **React/TypeScript** workspace and server-rendered intake, inspector and report pages use the same backend. Built frontend assets ship with the application. **Docker** is used for local test execution.

| Interface | Entry points |
|---|---|
| **CLI** | `vulntrace import PATH COMMIT`, `import-zip FILE --collection NAME`, `inspect SNAPSHOT`, `scan SNAPSHOT`, `verify TARGET [--base BASE]`, `report ASSESSMENT`. Run via `uv run`; use actual IDs returned by the application. |
| **HTTP** | `/docs` and `/openapi.json` describe the API. Use `/api/scans/{id}/findings` to browse scan candidates and `/api/findings/{id}` to see a candidate and its review history. Core reads also include `/api/impact/{id}`, `/api/verification-runs/{id}`, `/api/evidence/{id}`, `/api/assessments/{id}` and `/api/reports/{id}`. |
| **Model Context Protocol (MCP)** | `vulntrace-mcp` exposes read-only stdio tools for snapshot discovery, component search, dependency traces, scan findings, source excerpts, assessments and test observations. A model client can explain cited records; it cannot approve a mapping, execute a test or publish evidence through these tools. No hosted model is required. |

For a local installation, use Python 3.12 or 3.13, `uv`, Git and PostgreSQL 16. [Local setup](PROJECT_CONTEXT.md#local-setup) covers dependencies and database configuration. Apply `uv run --locked alembic upgrade head` (schema `0012_scan_analyzers`). For pytest verification, build `docker build -t vulntrace-pytest:m5 runner`. Start the API on loopback. Set `VULNTRACE_WEB_VERIFY=1` to allow browser launches and `VULNTRACE_GIT_ROOT` to allow browser Git intake. Retain the managed ZIP Git store with the database and keep original Git objects available for execution and ancillary-input checks.

## Current boundaries

- **Scope:** Local, single-operator repositories. There is no remote clone or branch ingestion, account system, authenticated reviewer identity, scheduler, or streaming job log. Imports, snapshots and test runs have explicit size and time limits.
- **Coverage:** The Python index, supported route patterns, reviewed mappings and scanner rules cover only what they recognize. An empty trace means no confirmed path was found. A clean scan or passing reviewed check does not establish that the whole application is secure.
- **Execution:** The supported unit is one non-parametrized pytest case. Dependencies must already be in the trusted runner image. Dispatch traces cover observed indexed Python frames, not native calls, child processes, other threads or unexecuted alternatives.
- **Scale and trust:** Graph browsing pages its results but still loads a snapshot inventory. Large-repository performance and real-project detection rates have not been established. Published records preserve application history; they are not independently attested or tamper-proof against a database administrator.

For implementation details, see the [delivery milestones](IMPLEMENTATION_PLAN.md), [architecture and database contracts](ARCHITECTURE.md), [current workspace capabilities](UI_WORKSPACE.md), [engineering decisions](DECISIONS.md), [test and evaluation record](TESTING.md), and [known limitations and exact limits](KNOWN_ISSUES.md).
