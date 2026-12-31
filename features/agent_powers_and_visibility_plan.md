# Watchpost agent: more powers, more visibility


## Status (2026-12-31)
Phases 0, A, B and C are built and committed (`736dda6`). Phase D (proposals queue, wider investigation) is not
built. Each built feature is described in `docs/user-guide/operations/agent/`.

Changed while building:
- Server code is in new modules: `watchpost/agent_memory.py`, `agent_notes.py`, `briefing.py`; the UI is in
  `static/app/views/agent-learning.js`.
- The model is told past alert verdicts for alert investigations and new outbound destinations only, not for
  every detector.
- **Today**, **Notes**, **Memory** and **Activity** are for analysts and admins; viewers do not see them.

## Context
The agent (`C:\_web_apps_2025\watchpost\watchpost-agent`) reads events, runs six detectors, asks a local Ollama model and posts findings to the **Agent** page. You want more powers, to see what it is doing, to catch what you normally miss, and to teach it true/false positives.

Gaps found in the code:
- Agent findings have a status (open, acknowledged, resolved, dismissed) but **no TP/FP verdict**. Only alerts have one (`queries.DISPOSITIONS`).
- Nothing you decide reaches the next analysis. The model starts from zero each time.
- Weak leads (below score 50, e.g. a new program at 40) and low-rated window reviews are **never shown**.
- The agent's action log (`data\agent.db`, table `audit`) is not visible in the UI.
- The duplicate-alert check exists only in the stale copy `C:\_web_apps_2025\watchpost-agent`; the running agent lacks it.

Your choices: **investigate and propose** (nothing changes without your click); build A, then B, then C.

## Feature list

| Phase | Feature | What you get |
|---|---|---|
| 0 | No duplicate alerts | Restore the dropped check |
| A | TP / FP / Benign on findings | One click plus a reason |
| A | Agent memory tab | What it learned, from which finding, times matched, edit / revoke / expiry |
| A | Smarter analysis | "You closed a similar one as FP because…" shown on the finding and given to the model |
| A | Activity timeline | What it read, raised, skipped and why, model errors, tokens |
| A | Scorecard | TP/FP rate per detector, so you see which one is noisy |
| B | Health briefing | Watchpost health, silent or late log sources, failed detection runs, ingest errors, agent lag |
| B | "You may have missed" | Unacknowledged alerts, findings with no verdict, new hosts, accounts and outbound destinations, threat-list matches, exceptions about to expire, volume of dropped logs |
| C | Oddities notebook | Weak leads and odd log lines, each marked **Worry**, **Normal** (saved to memory) or **Ignore** |
| Later (D) | Proposals queue | Agent drafts Whitelist entries, suppressions, rule tuning; you Approve |
| Later (D) | Wider investigation | Reads entity risk, threat intel, alert history; "Ask the agent" about a finding or host |

Not included: acting on alerts by itself, or running commands on servers.

## Safety rules for learning
- Memory lives in Watchpost's database, not `C:\ai\memories` (that is git-tracked and holds no log data).
- An FP/Benign match **labels** the finding and tells the model; it does not hide it. A separate tick, **Don't raise again**, hides it, with an expiry (default 30 days).
- A match needs detector + host + program or command (or destination). Never a program name across all hosts unless you widen it.
- Threat-listed events are never hidden.
- Only signed-in users create memory; the agent token can only read it. A crafted log line cannot teach the agent.

## Phase 0: duplicates
Port `alerted()` and its two call sites from `..\watchpost-agent\agent.py`, `client.py` and tests into the in-repo agent. The server route `/api/agent/alerted` already exists. Merge by hand: the in-repo files have newer changes.

## Phase A: learn and show
Server:
- `watchpost/db.py`: `_ensure_column` for `disposition`, `disposition_reason`, `disposition_at` on `agent_findings`; new tables `agent_memories` and `agent_activity` (capped like `agent_runs`).
- `watchpost/agent_api.py`: `set_verdict` (reuse `queries.DISPOSITIONS`, `catalog_name`, `db.audit`); TP → resolved, FP/Benign → dismissed; create/list/revoke memories; add active memories to `agent_config` (as the whitelist is); accept activity lines in `save_run`; per-detector counts in `list_findings`.
- `watchpost/server.py`: verdict and memory routes beside the existing `/api/agent/*` ones (role analyst; signed-in users only for writes).

Agent:
- New `watchpost-agent/memory.py`: match memories, reusing the pattern and address matching in `exceptions.py`.
- `findings.py`: add up to 3 matching past verdicts to `bundle()`; record the match on the finding.
- `llm.py`: tell the model past verdicts are analyst context, separate from untrusted log data.
- `agent.py`: apply "Don't raise again"; also read verdicts of resolved Watchpost alerts for the same rule and host; send `state.audit` lines with the run report.

UI (`static/app/views/agent.js`): verdict buttons and reason on each card; tabs **Findings · Memory · Activity · Settings**; scorecard above the findings.

## Phase B: briefing
- New `watchpost/briefing.py`, `GET /api/agent/briefing`, built by code (no model needed). Reuse `health.run_health_checks`, `sources.inventory`, `agent_api.status_of`, `detection_runs`, `error_log`, alert queries, `suppression_stats`.
- New **Today** tab, first on the Agent page: what needs action, worst first, each item linking to its page. No agent restart needed.

## Phase C: notebook
- Table `agent_observations`, route `POST /api/agent/observations` (agent token), deduplicated by fingerprint and capped per run.
- Agent posts what it now drops: candidates below `score_threshold`, `review_window` answers under medium or 0.5 confidence, and log lines stored as `other` in a shape not seen before.
- **Notes** tab: Worry (makes a finding), Normal (benign memory), Ignore.

## Working rules
- Current Watchpost rules, parsers and alert behaviour stay unchanged; everything here is additive.
- Check `git status` and file times first (other sessions share this checkout). No commits unless you ask.

## Verification
- New tests: `tests/test_agent_memory.py` (server), `watchpost-agent/tests/test_memory.py` (matching, expiry, threat-listed never hidden, different host does not match).
- Existing: `test_agent_api.py`, `test_agent_exceptions.py`, `tests.test_agent`, `tests.test_exceptions`, run with `python -X utf8`, compared with a baseline taken before the change.
- End to end on a scratch instance (temp `SIEM_DB`, free port): demo data → run agent `-Once` → mark a finding FP → replay → confirm the label, the memory hit count and the activity lines in the browser.
- Live use needs a restart of Watchpost and the agent.
