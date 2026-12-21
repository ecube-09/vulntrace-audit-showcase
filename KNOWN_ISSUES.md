# Known issues and limitations

- Input is a local, operator-selected Git worktree or bounded ZIP. Bare repositories, branches
  as input, remote URLs, submodule contents and non-UTF-8 indexed paths are unsupported.
  The canonical path is repository identity; moving/cloning creates a new identity.
- Python, JavaScript/JSX, TypeScript/TSX and Go share the same intake limits: 4 MiB Git tree listing, 2,000 indexable entries,
  1 MiB per indexed blob and 32 MiB indexed source per snapshot. Reimports reread and
  parse inputs before the unique key suppresses duplicate publication.
- AST declarations are syntax observations, not runtime resolution. Router mount prefixes,
  computed imports, conditional registration, middleware, pytest plugins and fixtures
  are not generally resolved. The architecture graph follows unambiguous local imports
  and records actual dispatch during traced test calls; neither is a whole-program runtime graph.
  Test candidates follow basic filename/name conventions.
  Absence of a route or diagnostic is not proof of complete coverage.
- Only local repository intake is implemented. Intake bounds are not a hostile-input execution
  sandbox. The local Git reader/parser currently has no process-wide CPU or memory isolation.
  M5 isolates test execution in Docker; the Git reader/parser itself still runs on the host.
- Local Compose PostgreSQL startup and migration have been exercised. The automated
  acceptance suite uses a separate disposable PostgreSQL cluster.
- The API is for a trusted single operator on loopback. Actor names are supplied by that
  operator, not authenticated identities. `/docs` uses FastAPI's standard CDN-backed
  Swagger UI; the HTML inspector and JSON endpoints do not rely on it.
- Review coverage is manual and may be incomplete. Trace consults current decisions for
  one snapshot and returns one witness per reachable revision, not all possible paths
  or a time-travel graph. All review events remain inspectable.
- Non-Python declaration fingerprints cover their exact source spans. All non-Python code remains in the conservative runtime-input inventory: even a formatting change can invalidate earlier evidence. Only Python has static call resolution and runtime dispatch capture. Web import edges require an exact relative source path; there is no bundler or Go package resolution.
- Impact is limited by reviewed dependencies and static syntax. Dynamic dispatch,
  undeclared dependencies, external services and dependencies on documentation are not
  inferred. Ancillary runtime inputs require locally readable Git objects. Broad config
  changes are conservative; an empty result is not a claim of complete coverage.
- External evidence assumes a trusted reporter and an accurate runner digest. Import one
  JUnit case, using pytest classname naming for Python or the exact file/name pair for another supported language. A killed
  run that produced no XML cannot establish a result. Changed check names must be
  reviewed; selecting a new baseline is an explicit operator choice. Assessment is
  relative to the two named snapshots, not an automatic search over Git ancestry.
- M5 runs reviewed, non-parametrized nodes only. Its fixed Pytest profile uses the
  repository root, ignores project pytest.ini/addopts and disables installed plugin
  autoload. Repository `conftest.py` still runs. The default image contains Python and
  Pytest; supply `--image` with a trusted derivative containing required application
  dependencies. There is no installation during a check, live DB or external service.
  A result describes this profile; isolation does not attest that test code is honest.
- Runner limits: Linux Docker, regular Git files only (no links/submodules), 4,000 files,
  8 MiB per file, 32 MiB of source per tree, at most 64 selected tests, and 30 seconds
  per test by default (`--timeout` 1–120). Batches are synchronous and sequential. A
  timeout with no usable report is visible in run history, not a new M4 observation.
- Static coverage is intentionally measurable: Ruff rules `F821,F823,B006,B012,S501,S506`
  plus parser diagnostics and one offline source-package advisory (CVE-2024-35195).
  Advisory matching requires literal Requests title/version declarations in
  `requests/__version__.py`; it does not resolve dependencies, identify unlabeled
  forks, or determine whether a downstream backport fixes the behavior.
  Ruff checks include undefined names and selected unsafe configuration
  patterns. A clean scan does not establish functional correctness, coverage of authorization
  logic, or deployment security. No production services are contacted.
- ZIP limits: 16 MiB compressed, 32 MiB expanded, 4,000 entries, 8 MiB per file, plus the
  source index limits above. Stored/deflated regular files only. Enclosing directories are retained;
  ZIP versions must use consistent layouts and the same collection to compare meaningfully.
  Collection names are case-insensitive. The archive store uses POSIX file locks.
- JavaScript/TypeScript scans recognize direct `eval` calls; Go scans recognize the literal field `InsecureSkipVerify: true`. These are syntax observations, not type resolution or runtime findings. Malformed UTF-8 or syntax is skipped rather than passed through Ruff.
- Ruff runs locally against stored Python, with a fixed Python 3.12 lint target, normalized
  temporary filenames, no repository settings or suppressions, 60 seconds and 4 MiB of
  diagnostics per invocation. Encoding failures and unavailable blobs are listed as skipped.
  An MCP client chooses its own model and data-sharing policy; citations ground explanations
  but cannot guarantee that a model interprets them correctly.
- Graph inventories are loaded per snapshot; the component browser pages its results but
  large-repo performance and real-project false-positive/false-negative rates are unmeasured.
