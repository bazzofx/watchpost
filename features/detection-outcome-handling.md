# Detection reads the operation outcome

Priority 1 fix, 2027-01-02.

## Root cause

- `engine.RULE_EVENT_FIELDS`, the columns detection loads, did not include `events.outcome`.
- The runtime rules tested `outcome != "failure"`. With the field missing this was always true, so a refused
  command or file write alerted like a successful one.
- Live ingest, manual runs and backtests all used that list. Only the rule **Smoke test** loaded `outcome`, so it
  disagreed with real detection.
- Found alongside it: a **backtest** did not load the runtime columns (`operation`, `exe`, `cmdline`...), so a
  backtest of a runtime rule found nothing.

## Fix

- `outcome` is now loaded. No database change: the column already existed.
- `engine.enrich()` adds dropped-line counts, CRS matches and runtime columns for both detection and backtests.

| Rules | success | failure | no outcome |
| --- | --- | --- | --- |
| Runtime rules for programs, files, modules, services, containers (auditd and Docker records) | alert | quiet | quiet |
| Runtime network rules (`Network Connect` / `Network Accept`) | alert | alert | alert |
| Login rules: success after failures, off-hours privileged login, impossible travel | alert | quiet | alert |
| Escalation rules: escalation after login, account created through sudo | alert | quiet | alert |
| Rules about failures (brute force, password spray, repeated failures) | unchanged | unchanged | unchanged |
| Cloud audit logging stopped or deleted | alert | alert, titled "denied" | alert |

- Network rules see the attempt on purpose: a non-blocking `connect` reports failure and can still connect.
- Log-based rules accept a missing outcome because a `sudo` or VPN log line usually states none. Requiring
  `success` there would stop real detections.

## Left as they were

These count an attempt as activity worth seeing, so a failed event still counts: IAM change by a new principal,
privileged action from a new source, data transfer volume, unsanctioned cloud service.

Saved-search rules still cannot filter on `outcome`.

Alerts raised earlier from failed operations stay as they are. Restart Watchpost to load the fix.

## Tests

`tests/test_outcome_detection.py`

## Test results

Pending.
