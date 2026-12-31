# Agentic SOC (the Agent page)

`watchpost-agent` is a separate program that reads Watchpost's events, looks for signs of malicious activity,
asks a local model for a hypothesis, and raises **findings** on the **Agent** page. It is advisory: it reads
events and writes findings. It runs nothing on any host and changes no rule, alert or event.

Stopping it does not affect log collection or detection.

## How it fits together

```
Linux servers --> Watchpost (ingest, rules, alerts, incidents)
                      |  ^
    read with a token |  | findings and run reports
                      v  |
                  watchpost-agent  <-->  Ollama (local model)
                  data\agent.db (its own copy of recent events)
```

The agent talks to Watchpost only through `/api/agent/*` and the alert routes, never the database. See the
[API reference](../../API.md#agentic-soc).

## Set up

You need Python, [Ollama](https://ollama.com) and a Watchpost that has been restarted since the agent was
added (the restart creates its tables and routes).

1. In **Admin > API tokens**, create a token with role **Analyst** and capabilities **read** and **agent**
   only. Untick **ingest**.
2. Save the token, which is shown once, in `watchpost-agent\data\token.txt`.
3. Pull the model: `ollama pull qwen3.5`.
4. From the `watchpost-agent` folder, run `.\start_agent.ps1`, or `.\start_agent.ps1 -Once` for a single cycle.

| Variable | Default | |
| --- | --- | --- |
| `WATCHPOST_URL` | `http://127.0.0.1:8080` | Must be https unless it is this machine |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Same rule. `start_agent.ps1 -Ollama` sets it |
| `AGENT_DATA` | `watchpost-agent\data` | Token and state database |
| `AGENT_CACHE_DAYS` | `7` | How long events are kept for history checks |

On the first run the agent reads every event Watchpost holds. "Never seen before" checks stay quiet until a
host has 24 hours of history.

## The Agent page

- **Status banner** at the top, and a status pill in the top bar of every page (a dot on a phone):

  | Status | Meaning |
  | --- | --- |
  | Analyzing | The last run succeeded |
  | Paused | **Agent on** is unticked |
  | Offline | No run reported yet, or none for more than twice the interval plus 5 minutes |
  | Model offline | Ollama is not running, the model is missing, or its answer was unusable |
  | Log error | The run failed, or Watchpost could not be reached during it |
  | Error | Anything else, or the status could not be fetched |

- **Run facts:** last run and result, the age of the newest event the agent has, and model calls in the last
  24 hours. **Analyse now** (analyst) asks for a full run at the next check.
- **Today** tab (analyst): what needs a person, worst first. See below.
- **Findings** tab: filter by **Open**, **Acknowledged**, **Resolved**, **Dismissed** or **All**. Each finding
  shows the summary, hypothesis, confidence, why it was picked up, other explanations, suggested checks, any
  linked alerts and the evidence events. Text marked *not analysed* comes from the detectors alone.
- **Notes**, **Memory** and **Activity** tabs (analyst). See below.
- **Settings** tab (admin).

### Working a finding (analyst)

| Button | Effect |
| --- | --- |
| Acknowledge | You are looking at it |
| Resolve | Done. It reopens if it gains new events |
| Dismiss | Not interesting. It stays dismissed |
| Reopen | Back to open |

A finding is not an alert: it takes no part in correlation or incidents. It keeps its own copy of up to 60
evidence events, so it stays readable after retention or endpoint removal deletes the originals.

### Teaching the agent (verdicts and memory)

**Give a verdict** under a finding: **True positive** (resolves it), **False positive** or **Benign** (dismisses
it), with the reason. With **Remember for similar activity** ticked, a memory is kept for the detector, the
server and the program, command or address shown; edit them before saving. `*` matches any text.

- A later match is labelled with your verdict and reason, and the model is told them.
- It is still raised unless you tick **Don't raise this again** (30 days by default). Threat-listed events are
  raised anyway.
- **Reopen** removes the memory made from that finding. The **Memory** tab edits, expires or forgets any of
  them and shows how often each matched.
- Only signed-in users write memory; the agent's token only reads it, so log text cannot teach it.
- The model is also told how recent alerts of the same rule on that server were closed.

The **Detector scorecard** on the Findings tab counts your verdicts per detector.

### Today, Notes and Activity

- **Today** is built from what Watchpost holds, without a model: failing health checks, silent or late log
  sources, failed detection runs, errors, the agent not reporting, alerts nobody picked up, findings without a
  verdict, new hosts, accounts and outbound destinations, threat-list matches, exceptions expiring within
  7 days and excluded logs. Demo data is left out.
- **Notes** holds what is too weak to be a finding: leads under the score, minor model remarks (window review
  only) and new kinds of unclassified log line. **Worry** makes a finding, **Normal** remembers it and stops it
  for 30 days (a log line has no program or address, so it is only closed), **Ignore** hides it.
- **Activity** lists what the agent raised and what it chose not to raise, and why.

## What it looks for

| Detector | Looks for | Score |
| --- | --- | --- |
| Service account or server starting a shell | A shell or network tool started by `www-data`, `mysql`, `postgres` and similar, or by a web or database server | 80, or 90 for a network tool |
| Suspicious command lines | Download piped to a shell, reverse shells, logs removed, auditing or the firewall turned off, reading `/etc/shadow`, set-user-ID bits, programs run from temporary folders | 65 to 90 |
| Program never seen on the host before | A new program or `sudo` command | 30 to 55 |
| Failed logins, then access or a change | At least 3 failures, then a success and/or a privilege or account change | 35 to 90 |
| Persistence and security configuration changes | Accounts, SSH, scheduled tasks, services, security settings, firewall, kernel modules, audit daemon | 50 to 75 |
| New outbound destination after a tool ran | A first-time destination within 2 minutes of a network tool or a program in `/tmp` | 55 |

Leads that share events, or the same session or process group within the lookback, become one finding. Its
score is the highest detector score plus 10 for each additional detector, up to 100. From the score: 90 and
above is critical, 75 high, 50 medium, below that low. The model can raise that severity but never lower it.

Every 30 seconds the agent pulls new events and runs the detectors. A full cycle, every 5 minutes, handles
every candidate at or above the finding score (50). In between, only those at or above the urgent score (80)
are handled. The model is asked again only when a finding gains a new kind of evidence, not for repeats.

## Settings

The agent reads these at its next check; no restart is needed. Changes are audited.

| Setting | Default | Notes |
| --- | --- | --- |
| Agent on | on | |
| Review the logs on a schedule | on | Runs the detectors |
| Investigate Watchpost alerts | **off** | While off, findings linked to an alert are hidden from the page (not deleted); the alert is on the Alerts page |
| Include demo (synthetic) data | off | |
| Run every / Look back over | 5 / 30 minutes | |
| Check for urgent activity every | 30 seconds | |
| Raise a finding at score / Do not wait at score | 50 / 80 | |
| Detectors | all on | |
| Exceptions (all servers) | empty | See below |
| Ignore known activity | empty | Text in a command or message; start with `host=name` to limit it to one server |
| Watchpost alerts to investigate | high and above, every rule | Used only while alert investigation is on |
| Ask the model for a hypothesis | on | Off: findings come from the detectors alone |
| Also review a summary of each window | off | The model also reads notable events no detector flagged |
| Model | `qwen3.5:latest` | Any installed Ollama model |
| Most calls an hour / Most tokens a day | 12 / 200,000 | |

### Exceptions

One entry per line. `*` matches any text.

- **IP addresses:** an address, network or pattern (`192.168.8.20`, `10.0.0.0/8`, `192.168.*`). For an
  outbound connection the destination is compared, otherwise the source.
- **Programs:** a file name or full path (`uname`, `/usr/lib/postgresql/*/bin/pg_isready`).
- **Commands:** the whole command line (`apt-get update*`).

A detector lead is dropped when all its addresses are listed, or the program or command it is about is. An
alert is skipped only when every event of its evidence is listed. Threat-listed events are never excepted,
and findings already on the page stay.

The agent also follows each server's [Connections Whitelist](endpoints.md): an entry applies to that
server's alerts of its rule and, for `server_egress_new_dest`, to the agent's own outbound checks. The
agent's exceptions do not change Watchpost's own alerts.

## Limits

- It cannot see events that Process Log Exclusion drops or traffic aggregation only counts.
- Auditd records no process start time, so parent processes are inferred from the latest earlier program with
  that PID on the host.
- Firewall records name no process: "a tool ran, then a new destination" is a link in time only.
- A detector finding can describe activity that already has a Watchpost alert, so the same activity may
  appear on both pages.
- A small local model can be wrong or overconfident. Check the evidence before acting.
- It takes no response action.

## Security

- The token can read what an analyst can read, and its `agent` capability writes only findings and run
  reports.
- `watchpost-agent\data\` holds the token and a copy of recent log events. Keep it readable by the agent's
  account only, and out of version control.
- Log text is untrusted and may try to steer the model. It is passed as data, the answer is checked against a
  fixed format and must cite events it was given, and the model has no tools. Its wording can still be
  influenced.

## Troubleshooting

| Problem | Check |
| --- | --- |
| "The agent has not reported yet" | Start `start_agent.ps1` and read its console |
| `no API token` or `does not hold a Watchpost API token` | `data\token.txt` in the agent folder |
| `403` in the agent's console | The token needs role Analyst and capabilities `read` and `agent` |
| Model offline | Start Ollama and run `ollama pull <model>`. Findings are still raised; analysis is retried |
| No findings | A new host needs 24 hours of history for "never seen before" checks; also check exceptions and the score |
| Alerts are not investigated | Turn on **Investigate Watchpost alerts** |
