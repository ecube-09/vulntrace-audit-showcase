# Status Board · VulnTrace demo

A three-service status board and a small collection of code-review exercises.
Run `python3 preview.py` for the offline board. It reads `services.json`; it
doesn't run the probe, use credentials, or install any dependencies. VulnTrace
can review the repository without running the preview.

## Five-minute walkthrough

1. **Import.** In VulnTrace's **Review code**, paste
   `https://github.com/ecube-09/vulntrace-status-board-demo` and click **Scan GitHub repository**.
   For an offline presentation, use GitHub's **Code → Download ZIP** beforehand
   and choose **Scan source** instead. These are alternative inputs to the same review.
2. **Show the evidence.** Expect four rule findings across eight source files.
   Open `health.py` from the Python finding: this call explicitly disables
   server certificate verification. Remove `verify=False` to restore the default.
   Show the captured source line. The **Source library** also lets you find
   `standardTLS` by opening `probes/transport.go` alongside the flagged configuration.
3. **Make a review decision.** On the Python finding choose **Confirmed**,
   enter the presenter's name, and explain what the line shows. Compare the
   JavaScript finding: it really calls `eval`, but its operands come from a
   fixed map. Don't claim arbitrary user input reaches it. Use **Unresolved**
   if more context is needed, and show how the rationale appears in decision history.
4. **Run the local model review.** This is an independent pass over source
   for authorization and sensitive logging. `audit.py` passes a password to
   the logger; `incident.ts` checks ownership. Inspect the actual findings,
   citations, rejected suggestions and reviewed ranges. If it misses the log,
   call that a miss. Don't count the four rule findings as model detections.
5. **Hand off the result.** On a finding, ask the **Review assistant**
   “What does confirmed mean?” and download its brief. This assistant explains
   decisions; it is separate from model-based code review. Reopen the rule
   scan through **Scan history** and download the JSON review report. Show
   the rule, source location and latest reviewer note together.

## Answer key

| Source | Expected result | Interpretation |
| --- | --- | --- |
| `health.py` | `S501` | Certificate verification is disabled for a probe at a reserved `.invalid` address. |
| `probes/transport.go` | `GO-TLS-VERIFY` | The legacy configuration disables certificate checks; the standard configuration does not. Neither opens a connection. |
| `labels.js` | `JS-EVAL` | Replace the evaluated expressions with ordinary labels. The finding identifies the call, not its exploitability. |
| `fixtures/requests/__version__.py` | `CVE-2024-35195` | Synthetic version metadata matches the offline advisory. The board does not ship or install the affected library. |
| `audit.py` | Model-review target only | Omit the password from the sign-in log. There are no real credentials in the demo. |
| `incident.ts`, `summary.js`, `preview.py` | No rule findings expected | Controls for ordinary ownership checks, string formatting and offline display. |
