# Status board review fixture

Import this folder as a ZIP into VulnTrace. The four independent source modules
are for source review; there is no server to start or dependency to install.

| File | Expected observation | Suggested change |
| --- | --- | --- |
| `health.py` | `S501`: the HTTP client disables certificate verification. | Remove `verify=False`; use the default trust store or the appropriate CA bundle. |
| `labels.js` | `JS-EVAL`: the badge formatter evaluates a string. The map contains only internal constants, so this is a review candidate, not evidence of arbitrary user code execution. | Store the final display strings and return the map value directly. |
| `audit.py` | Sensitive logging: the password is passed to the logger. This exercises the optional local model, not a fixed rule. | Omit the password from the log event. |
| `summary.js` | Negative control: formatting a count should produce no candidate. | None. |

The rule scan should return two candidates. Model output is evaluated separately:
a useful result cites the password logging line, and a clean result would be a miss
for that case.
