# VulnTrace mini-project demonstration

**Question for the judges:** “If I change the importer, what evidence do I have that it still protects an incident that already belongs to the authored corpus?”

The application under review is the **Historical Incident and Runbook Assistant** from the supplied `soc-main.zip`. **VulnTrace** is the mini project being demonstrated. There is no need to start the SOC application, a language model, or its frontend. The presentation uses saved local records and one real SOC pytest case.

## Five-minute walkthrough

| Time | Open and show | What to say |
|---|---|---|
| 0:00–0:40 | [Original snapshot: the TypeScript/JSX frontend](http://127.0.0.1:8018/repositories?sid=4&file=soc-main/frontend/src/App.tsx). Show `App.tsx`, then filter the tree for `ingest_markdown.py`. | “This is a real mixed-language repository. VulnTrace indexed 77 files: 59 Python, 4 TypeScript and 14 TSX. The inspector reads the captured source, so a citation still points to the same revision later.” |
| 0:40–1:25 | [Scan #9](http://127.0.0.1:8018/scans/9), then [baseline report #1](http://127.0.0.1:8018/reports/1). | “The configured scanner found zero candidates. That does **not** answer my question about overwriting incidents. For that, I linked the importer and an existing SOC test to a requirement. The test attempted to import an existing authored ID and expected a rejection. It passed on snapshot 4.” |
| 1:25–2:25 | [Comparison #3](http://127.0.0.1:8018/comparisons?impact=3). Select `soc-main/backend/app/ingest_markdown.py` and `import_file`. Show the one-line diff. | “I made a local demonstration copy and changed only the wording of the rejection. The check and the test are untouched. This is not a second upstream release. VulnTrace shows which implementation changed and which requirement needs another look.” |
| 2:25–3:15 | [Reviewed dependency trace](http://127.0.0.1:8018/inspect/5/trace/5099), then [pre-rerun report #2](http://127.0.0.1:8018/reports/2). Point to `stale` and the reason naming `import_file`. | “This link was explicitly reviewed. The previous pass still describes the original code. It is stale for the changed implementation. Stale is not a failed test.” |
| 3:15–4:15 | [Target evidence #2](http://127.0.0.1:8018/verification?sid=5&evidence=2). Show the test name, origin snapshot, and **Download JUnit XML**. | “VulnTrace selected the one reviewed check for this requirement and ran it again in an offline Docker container. The target artifact records one test, zero failures, zero errors and zero skips. This pass belongs to snapshot 5.” |
| 4:15–5:00 | [Final report #3](http://127.0.0.1:8018/reports/3). Switch back to the still-open [report #2](http://127.0.0.1:8018/reports/2). | “The requirement is verified again using target evidence. The earlier report still says stale because it records what we knew then. Someone reviewing my conclusion can inspect the code, decision and test result behind it.” |

**Closing line:** “A scanner tells me what to inspect. VulnTrace tells me which earlier result a change calls into question, what was retested, and which revision the answer belongs to.”

## If a judge asks to see the test run live

The reports above are already published. To execute the same selective check again on this machine, run this from the VulnTrace project root with Docker and PostgreSQL running:

```sh
uv run --locked vulntrace verify 5 --base 4 --image vulntrace-soc-judges:2
```

Look in `report.checks` for `test_an_import_cannot_overwrite_an_authored_case`, `outcome: passed`, and a new evidence ID. This is a **new run**; it will not rewrite report #3. Use the CLI for this replay: the prepared image contains the dependencies and package path needed by the SOC test; the default web runner does not. The earlier setup attempt visible in history used an image with the wrong import path and produced **no evidence**.

## What was verified

| Record | Observed result |
|---|---|
| Input | Original ZIP SHA-256: `46286440b9c7691eb6490868aa452aad949c1e9acdd61bcb8557a0701403623d`. Snapshots 4 and 5 are ZIP captures identified by synthetic Git commits. The supplied ZIP was not edited. |
| Index and scans | All 77 supported source files indexed without diagnostics; 148 test candidates and 14 route declarations. Both scans (#9 and #10) checked 77 files, skipped none and returned zero findings under the configured rules. Candidates are not executed tests. |
| Change and review | One file and one function changed. Requirement `soc-protect-authored-incident` v1 has confirmed implementation and test mappings at each snapshot. [Exact diff](http://127.0.0.1:8018/api/impact/3/diff?path=soc-main/backend/app/ingest_markdown.py) · [investigation export](http://127.0.0.1:8018/api/impact/3/export). |
| Execution and publication | [Baseline run](http://127.0.0.1:8018/verification?sid=4&run=5620766f-38f0-440c-b053-aae3ff23c2a1) and [selective target run](http://127.0.0.1:8018/verification?sid=5&run=7407d2e5-095d-4371-85d7-9c9be18ca1ee) used the same runner environment. Evidence #1 belongs to snapshot 4; evidence #2 belongs to snapshot 5. Published states: **verified → stale → verified**. |

**Scope:** This verifies VulnTrace’s workflow for one reviewed behavior. It does not certify the SOC application, execute its entire test suite, or verify the frontend’s runtime behavior. Python and TypeScript/TSX indexing were exercised with this ZIP; it contains no Go source. The links and record IDs are for the prepared workspace at `127.0.0.1:8018`. Open the tabs before presenting; the two frozen target reports are particularly useful side by side.
