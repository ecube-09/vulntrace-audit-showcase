# VulnTrace audit demo

Can a status board keep a useful sign-in audit trail without recording the password? This project includes the original code, a one-line fix and a regression test that checks both properties. All test data is synthetic.

| Branch | Use it for |
|---|---|
| [`main`](https://github.com/ecube-09/vulntrace-audit-showcase/tree/main) | Scan the original status board. The audit test should fail. |
| [`fixed`](https://github.com/ecube-09/vulntrace-audit-showcase/tree/fixed) | Run the same test with only `audit.py` changed. The audit test should pass. [See the diff.](https://github.com/ecube-09/vulntrace-audit-showcase/compare/main...fixed) |
| [`showcase`](https://github.com/ecube-09/vulntrace-audit-showcase/tree/showcase#reproduce-the-demo-from-a-fresh-clone) | Run the complete VulnTrace application, scan both revisions, verify them in Docker and inspect the evidence. |

## Try the test first

With Git and [uv](https://docs.astral.sh/uv/) installed:

```sh
git clone https://github.com/ecube-09/vulntrace-audit-showcase.git
cd vulntrace-audit-showcase
uv run --no-project --python 3.12 --with pytest==9.2.0 python -m pytest -q test_sign_in.py
# Expected: one assertion failure because the synthetic credential appears in the log.
git switch fixed
uv run --no-project --python 3.12 --with pytest==9.2.0 python -m pytest -q test_sign_in.py
# Expected: one pass. The account is still in the audit event.
```

## Present the scan

Paste `https://github.com/ecube-09/vulntrace-audit-showcase` into **Scan GitHub repository** in the showcase version of VulnTrace. On `main`, expect five findings. Open `PY-CREDENTIAL-LOG` and follow the `password` parameter at `audit.py:5` to the logging call at line 6. For a fixed-only scan via ZIP intake, use the [fixed ZIP](https://github.com/ecube-09/vulntrace-audit-showcase/archive/refs/heads/fixed.zip).

The other four findings remain after the fix: `S501`, `JS-EVAL`, `GO-TLS-VERIFY` and an offline `CVE-2024-35195` match on synthetic Requests metadata. These are static observations. To see the failing and passing Docker evidence alongside them, follow the `showcase` branch instructions above. For the sample board’s offline display, run `python3 preview.py`.
