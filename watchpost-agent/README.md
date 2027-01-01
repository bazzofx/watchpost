# watchpost-agent

A separate program that reads Watchpost's events, looks for signs of malicious activity, asks a local model
for a hypothesis, and raises findings on Watchpost's **Agent** page. It can also investigate Watchpost alerts (off by default).
It is advisory: it reads events and writes findings, and does nothing on any host.
Full guide: [docs/user-guide/operations/agent.md](../docs/user-guide/operations/agent.md).

Python standard library only. Needs Watchpost with the `/api/agent/*` routes, and [Ollama](https://ollama.com).

## Start

1. Restart Watchpost so it loads the new routes and creates its tables.
2. In Watchpost, **Admin > API tokens**: create a token with role **Analyst** and capabilities **read** and
   **agent** only (untick ingest).
3. Save the token, shown once, in `data\token.txt` in this folder.
4. Pull the model if you don't have it: `ollama pull qwen3.5`.
5. Press **Start** on the Agent page, or run `.\start_agent.ps1` (or `.\start_agent.ps1 -Once` for a single cycle).

Everything else (interval, lookback, detectors, alert rules, model, limits, pause) is set on the Agent page and
read by the agent at its next check.

On the first run the agent reads every event Watchpost holds. "Never seen before" detections stay quiet until a
host has 24 hours of history.

| Variable | Default | |
| --- | --- | --- |
| `WATCHPOST_URL` | `http://127.0.0.1:8080` | Must be https unless it is this machine |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | |
| `AGENT_DATA` | `.\data` | Token, state database |
| `AGENT_CACHE_DAYS` | `7` | How long events are kept for history checks |

## How it works

Every check (30 s) it pulls new events, runs the detectors and asks the model about up to 5 waiting candidates at
or above the finding score, highest first. There is no limit on calls or tokens. A candidate is one
investigation: leads sharing events, or the same session or process group within the lookback. The model is
called when a candidate gains a new *kind* of evidence, not for repeats. It can raise the severity the detectors
set, never lower it.

Detectors: service account or server starting a shell; suspicious command lines; program never seen on the
host; failed logins followed by access or a change; persistence and security configuration changes; a new
outbound destination just after a network tool ran.

If Ollama is down, findings are still raised, marked not analysed, and retried three times. If Watchpost is
down, the agent waits; its cursor only moves with stored events.

## Exceptions

Agent page > Settings > **Exceptions** applies to every server. One entry per line, `*` matches any text:

- IP addresses, networks or patterns (`192.168.8.20`, `10.0.0.0/8`, `192.168.*`). For an outbound connection
  the destination is compared, otherwise the source.
- Programs, by file name or full path (`uname`, `/usr/lib/postgresql/*/bin/pg_isready`).
- Commands, the whole command line (`apt-get update*`).

A detector lead is dropped when all its addresses are listed, or the program or command it is about is. A
Watchpost alert is skipped only when every event of its evidence is listed. Threat-listed events are never
excepted. Findings already on the page stay, and an alert skipped this way is looked at again only when it
gains events. These do not change Watchpost's own alerts: use the endpoint's Connections Whitelist for that.

The agent also follows each server's **Connections Whitelist**, read with its settings. An entry applies to its
own server: to alerts of its rule, and, for new outbound destinations (`server_egress_new_dest`), to outbound
connections in the agent's own checks. Entries for other rules only affect that rule's alerts.

## Limits

- It cannot see events that Process Log Exclusion drops or traffic aggregation only counts.
- Auditd records no process start time, so parent processes are inferred from the latest earlier program with
  that PID on the host.
- Firewall records name no process: "tool ran, then new destination" is a link in time only.
- A small local model can be wrong or overconfident. Check the evidence before acting.
- Log text is untrusted and may try to steer the model. It is passed as data, the answer is checked, and the
  model has no tools; its wording can still be influenced.

## Security

- The token can read what an analyst can read and write only findings and run reports.
- `data\` holds the token and a copy of recent log events. Keep it readable by the agent's account only.
- Optional: run it under its own Windows account that can reach Watchpost's port and nothing of Watchpost's
  data folder.

## Tests

    python -X utf8 -m unittest tests.test_agent tests.test_exceptions
