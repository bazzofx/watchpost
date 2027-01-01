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
4. Press **Start** on the **Agent** page, or from the `watchpost-agent` folder run `.\start_agent.ps1`
   (`.\start_agent.ps1 -Once` for a single cycle).

### Start, pause and stop

Admins control the agent from the top of the **Agent** page. This works when the agent runs on the same machine
as Watchpost.

| Button | What it does |
| --- | --- |
| **Start** | Checks Ollama: if it is not installed, says how to install it; if it is not running, starts `ollama serve`. Then starts the agent, and turns **Agent on** back on |
| **Pause** / **Resume** | Turns **Agent on** off or on. The program keeps running and does nothing while paused |
| **Stop** | Ends the agent program. Ollama is left running, as other programs may use it |
| **Start Ollama** | Checks Ollama and starts `ollama serve` only if it is not running. The agent is not touched, so use it when Ollama has stopped under a running agent |

An agent started from the page writes its messages to `watchpost-agent\data\agent.log`, and keeps running when
Watchpost is closed. An agent started by hand is told to stop and leaves within a few seconds, or after the model
call it is making. Only one agent runs from a data folder at a time.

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
- **Findings** tab: filter by **Open**, **Resolved**, **Normal behaviour** or **All**. Each finding
  shows the summary, hypothesis, confidence, why it was picked up, other explanations, suggested checks, any
  linked alerts and the evidence events. Text marked *not analysed* comes from the powers alone.
- **Notes**, **Memory** and **Activity** tabs (analyst). See below.
- **[Powers](agent/powers.md)** tab (admin): what the agent watches the logs for.
- **[Skip rules](agent/skip-rules.md)** tab (analyst): what is dropped before the model, and how often.
- **Settings** tab (admin).

### Working a finding (analyst)

| Button | Effect | If it happens again |
| --- | --- | --- |
| Dismiss | Removes the finding from the page | It comes back |
| Resolve | Asks for a [verdict](agent/verdicts.md), then moves it to **Resolved** | It is raised again |
| Normal behaviour | Never raises it again; the model is not asked | Nothing is raised |
| Reopen | Back to **Open**, and what was learned from it is forgotten | |

Closing a finding also cancels a model question still waiting for it. The yellow **?** beside **Show** on the
**Findings** tab explains the buttons.

A finding is not an alert: it takes no part in correlation or incidents. It keeps its own copy of up to 60
evidence events, so it stays readable after retention or endpoint removal deletes the originals.

### Features

Each has its own page ([index](agent/README.md)):

- [No duplicate alerts](agent/no-duplicate-alerts.md)
- [Verdicts](agent/verdicts.md), [agent memory](agent/memory.md) and [smarter analysis](agent/smarter-analysis.md)
- [Activity timeline](agent/activity-timeline.md) and [power scorecard](agent/detector-scorecard.md)
- **Today** tab: [health briefing](agent/health-briefing.md) and [you may have missed](agent/missed-items.md),
  [ask why, and dismiss](agent/ask-and-dismiss.md)
- [Oddities notebook](agent/oddities-notebook.md)

## What it looks for

Each of these is a power, ticked or unticked in the [Powers](agent/powers.md) tab.

| Power | Looks for | Score |
| --- | --- | --- |
| Service account or server starting a shell | A shell or network tool started by `www-data`, `mysql`, `postgres` and similar, or by a web or database server | 80, or 90 for a network tool |
| Suspicious command lines | Download piped to a shell, reverse shells, logs removed, auditing or the firewall turned off, reading `/etc/shadow`, set-user-ID bits, programs run from temporary folders | 65 to 90 |
| Program never seen on the host before | A new program or `sudo` command | 30 to 55 |
| Failed logins, then access or a change | At least 3 failures, then a success and/or a privilege or account change | 35 to 90 |
| Persistence and security configuration changes | Accounts, SSH, scheduled tasks, services, security settings, firewall, kernel modules, audit daemon | 50 to 75 |
| New outbound destination after a tool ran | A first-time destination within 2 minutes of a network tool or a program in `/tmp` | 55 |

Leads that share events, or the same session or process group within the lookback, become one finding. Its
score is the highest power score plus 10 for each additional power, up to 100. From the score: 90 and
above is critical, 75 high, 50 medium, below that low. The model can raise that severity but never lower it.

Every 30 seconds the agent pulls new events and runs the ticked powers. A full cycle, every 5 minutes, handles
every candidate at or above the finding score (50). In between, only those at or above the urgent score (80)
are handled. The model is asked again only when a finding gains a new kind of evidence, not for repeats.

## Settings

The agent reads these at its next check; no restart is needed. Changes are audited.

| Setting | Default | Notes |
| --- | --- | --- |
| Agent on | on | |
| Review the logs on a schedule | on | Runs the powers |
| Investigate Watchpost alerts | **off** | While off, findings linked to an alert are hidden from the page (not deleted); the alert is on the Alerts page |
| Include demo (synthetic) data | off | |
| Run every / Look back over | 5 / 30 minutes | |
| Check for urgent activity every | 30 seconds | |
| Raise a finding at score / Do not wait at score | 50 / 80 | |
| Exceptions (all servers) | empty | See below |
| Ignore known activity | empty | Text in a command or message; start with `host=name` to limit it to one server |
| Watchpost alerts to investigate | high and above, every rule | Used only while alert investigation is on |
| Ask the model for a hypothesis | on | Off: findings come from the powers alone |
| Also review a summary of each window | off | The model also reads notable events no power flagged |
| Model | `qwen3.5:latest` | Any installed Ollama model |
| Most calls an hour / Most tokens a day | 12 / 200,000 | |

### Exceptions

One entry per line. `*` matches any text.

- **IP addresses:** an address, network or pattern (`192.168.8.20`, `10.0.0.0/8`, `192.168.*`). For an
  outbound connection the destination is compared, otherwise the source.
- **Programs:** a file name or full path (`uname`, `/usr/lib/postgresql/*/bin/pg_isready`).
- **Commands:** the whole command line (`apt-get update*`).

A lead from a power is dropped when all its addresses are listed, or the program or command it is about is. An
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
- Activity that already has a Watchpost alert is not raised again; an alert created later does not remove an
  existing finding.
- A small local model can be wrong or overconfident. Check the evidence before acting.
- It takes no response action.

## Security

- The token can read what an analyst can read, and its `agent` capability writes only findings, run
  reports and notes.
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
