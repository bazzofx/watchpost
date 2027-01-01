# watchpost-agent architecture: detail

The rules the agent uses to detect, group, analyse and post. Start with the [overview](architecture.md).

Written 2027-01-01 from the working tree, including changes not yet committed. Numbers are defaults unless noted.

- [Components](#components)
- [The loop](#the-loop)
- [Pulling events](#pulling-events)
- [Detectors](#detectors)
- [Filters before a candidate](#filters-before-a-candidate)
- [Candidates](#candidates)
- [Other sources of findings](#other-sources-of-findings)
- [Asking the model](#asking-the-model)
- [Posting and what Watchpost does with it](#posting-and-what-watchpost-does-with-it)
- [Retries and failures](#retries-and-failures)
- [Stored state](#stored-state)
- [Settings](#settings)
- [Limits and gaps](#limits-and-gaps)

## Components

| File | Role |
| --- | --- |
| `main.py` | The loop, Stop handling, one-instance lock |
| `agent.py` | One cycle: pull, detect, filter, analyse, post, report |
| `detectors/` | The six checks. `common.py` holds the shared helpers |
| `findings.py` | Merging leads into candidates, the model bundle, the finding sent to Watchpost |
| `skills.py` | Read-only context gathering from the event cache |
| `llm.py` | The Ollama call, the system prompt and the answer checks |
| `memory.py`, `exceptions.py` | Analyst memories, global exceptions and the Connections Whitelist |
| `state.py` | The agent's SQLite database |
| `client.py`, `config.py` | The Watchpost API client and the environment variables |
| `llm_v2.py` | **Not used.** Nothing imports it. It matches the last committed `llm.py`, with the long prompt |

On the Watchpost side, `watchpost/agent_api.py` serves events and settings and stores findings, `agent_memory.py` holds
verdicts and memories, `agent_notes.py` the notebook, `agent_remarks.py` the typed notes, and `agent_process.py`
starts and stops the agent and Ollama.

The agent talks only to the Watchpost API (with a token holding `read` and `agent`) and to Ollama. Plain `http` is
accepted only for this machine.

## The loop

`main.step` runs about every `fast_poll_seconds` (30):

1. Read the settings from `GET /api/agent/config`. A changed Stop value ends the program.
2. If **Agent on** is off (paused), do nothing else.
3. Choose the cycle type. It is **full** on the first check, every `interval_minutes` (5), or after **Run now**.
   Otherwise it is **quick**.
4. Run `Agent.cycle`, in this order:

| Step | Quick | Full |
| --- | --- | --- |
| Pull new events | yes | yes |
| Run detectors, filter, merge into candidates | yes | yes |
| Note new kinds of log line | yes | yes |
| Take in alerts (if on) | yes | yes |
| Window review (if on) | no | yes |
| Analyse and post candidates | score 80 and up | score 50 and up |
| Notebook notes for weak leads | no | yes |
| Send notebook notes | yes | yes |

5. After a full cycle, prune old state.
6. Report the run, if it was full, posted a finding or had an error.

An unexpected exception in a cycle is logged as `cycle_failed` and reported, and the loop carries on.

## Pulling events

The agent reads `GET /api/agent/events` after its cursor, 2,000 at a time and up to 50 pages per check. Events and the
cursor are stored in one transaction, so a crash can repeat a page but not skip one. If Watchpost's newest id is below
the cursor (database cleared or restored), the agent drops its events, baselines and alert marks and reads from the
start.

Storing an event also records **first seen** facts per host: each program (`exe`), each outbound destination and each
`sudo` command. A host's baseline is **ready** 24 hours after the agent first stored an event from it, by Watchpost's
ingest time.

Detectors see the **window**: events ingested within `lookback_minutes` (30).

## Detectors

Each detector only reads, and returns leads. A lead holds the detector, host, score, reason, event ids, a
**signature** (what happened, so a repeat is not new evidence) and a **group** (session id, else parent PID).

### service_shell

A `process_start` of a shell (`sh bash dash zsh ksh ash`) or network tool
(`curl wget nc ncat netcat socat telnet ssh scp`) where either:

- the parent program starts with `nginx apache2 httpd php-fpm tomcat mysqld mariadbd postgres redis-server`, or
- the effective user is `www-data apache nginx httpd tomcat mysql postgres redis nobody`.

Score: 90 for a network tool, 80 for a shell.

### suspicious_command

Matched against each program start's command line, and each `sudo` command. The highest match wins.

| Score | Match |
| --- | --- |
| 90 | `/dev/tcp` or `/dev/udp`; netcat with `-e`; a Python reverse shell |
| 85 | A download piped into a shell; base64 decoded into a shell; `socat ... exec:` |
| 75 | Stopping `auditd rsyslog ufw firewalld watchpost`, `auditctl -e 0`, `ufw disable`, `iptables -F` |
| 70 | Removing shell history or `/var/log` files; a program run from `/tmp /dev/shm /var/tmp` |
| 65 | Reading `/etc/shadow`; adding a set-user-ID bit |

### rare_program

The first time this host ran a program, or a `sudo` command, once the baseline is ready.

Score: 55 for a program under `/tmp /dev/shm /var/tmp /home /var/www`, 40 for another program, 30 for a `sudo`
command. On its own, only the first of these reaches a finding.

Anything first seen during the 24-hour learning period is never flagged by this detector.

### login_then_change

Failed logins are counted per host, one per account and second (auditd and the auth log report the same attempt). It
needs at least 3. A "change" is privilege escalation, a new user, or an account, group or password change.

| What followed | Score |
| --- | --- |
| A successful login, then a change | 90 |
| A successful login | 70 |
| A change | 60 |
| Nothing, 10 or more failures | 55 |
| Nothing, fewer than 10 failures | 35 |

### persistence_change

A successful file, account, kernel module or audit operation in the category `identity`, `privilege`, `SSH`,
`scheduled task`, `service`, `security config`, `firewall` or `kernel`. Four operations count in any category.

| Score | Operation or category |
| --- | --- |
| 75 | Audit daemon stopped |
| 70 | Audit rule removed |
| 65 | Kernel module loaded, user added |
| 60 | Other changes in `SSH`, `scheduled task`, `privilege` |
| 50 | Other changes in the remaining categories |

### exec_then_egress

Needs a ready baseline. A network tool, or a program run from `/tmp` or `/dev/shm`, followed within 120 seconds by the
first connection from the host to a destination. Score 55. Firewall records name no process, so this is a link in time
only.

## Filters before a candidate

Applied to detector leads, in this order:

1. **Suppressions**: a text (optionally `host=name text`) found in the command or message of the lead's last event.
2. **Exceptions and Connections Whitelist**: by address when every address in the lead is listed, or by the program or
   command the lead is about. Failed-login leads go by address only.
3. **Already has an alert**: the lead's main event is part of a Watchpost alert (`/api/agent/alerted`), so it is not
   raised twice.
4. **Memories**: what analysts recorded with verdicts. A matching memory labels the lead. With **don't raise again**
   it drops the lead.

A lead holding a threat-listed event is not dropped by an exception or a memory.

## Candidates

### Merging

A lead joins the host's candidate that shares any of its events. Failing that, it joins one with the same group whose
time span is within `lookback_minutes`. Failing that, it starts a new one, with the fingerprint
`tel:` + a hash of host, group, last event id and detector. The fingerprint is what ties later updates to the same
finding.

### Scoring

    score = min(100, highest detector score + 10 * (number of different detectors - 1))

Severity from the score: 90 and up `critical`, 75 `high`, 50 `medium`, else `low`.

### What asks for work

| Change to the candidate | Model asked again | Finding posted again |
| --- | --- | --- |
| New signature (a new kind of evidence) | Yes, with tries reset to 0 | Yes, at score 50 and up |
| New events, same signature | No | Yes, at score 50 and up |
| Score crosses 50 | No, unless the signature is also new | Yes |
| Nothing new | No | No |

A candidate under the threshold stays in the database as `queued`, unasked and unposted, until new evidence raises its
score.

### Statuses

| Status | Meaning |
| --- | --- |
| `queued` | Waiting for the model |
| `investigating` | Being asked now |
| `retry_pending` | A try failed, or the model was unavailable. Due at `next_attempt` |
| `completed` | Nothing more to ask |
| `failed` | Three tries used |

## Other sources of findings

**Alerts** (off by default). Open and investigating alerts at `alert_min_severity` (`high`) or above are linked to the
candidate that already holds their events, or start one. Score: the higher of the threshold and 50, 50, 60, 80 or 95
for `info` to `critical`. An alert already older than the lookback (at least 60 minutes) when first seen is skipped. It
is looked at again when it gains events.

**Window review** (off by default). On a full cycle, the model reviews up to 60 notable events per host: first-run
programs, `sudo`, outbound connections, authentication and file events. A `medium` or higher answer with confidence 0.5
or more becomes a candidate that already has its analysis. A weaker answer above `info` becomes a notebook note. The
same set of events is not reviewed twice.

**Notebook.** Weak leads, minor review answers and new kinds of log line (at most 10 per cycle, after the baseline is
ready) are posted as notes. Pressing **Worry** makes a `medium` finding. That finding is not sent to the model, because
the agent holds no candidate for it.

## Asking the model

### When

A candidate is asked about only when all of these hold:

- its score is at or above the cycle's minimum (50 full, 80 quick)
- it is `queued` or `retry_pending`, and `next_attempt` has passed
- **Use the model** is on
- the model was not already found unavailable in this cycle
- fewer than 12 calls in the last hour, and under 200,000 tokens in the last day
- a person has not closed the finding with nothing added since

When the budget is used up, findings are still posted, not analysed, and the candidates wait.

With **Use the model** off, a due candidate is marked `completed`. It is not asked later, even if the model is turned
back on and the agent restarts. Only a new kind of evidence queues it again.

### The bundle

| Field | Content |
| --- | --- |
| `host`, `window` | Which host, and the first and last event times |
| `why_selected` | The last 10 detector reasons |
| `events` | Up to 30 flagged events, then context events. Commands and messages are shortened |
| `history` | Whether each program is new on this host, and whether the baseline is long enough |
| `analyst_history` | Up to 3 matching memories and 3 closed alerts of the same rule on this host |
| `analyst_notes` | Typed notes, newest first, up to 2,000 characters |
| `questions` | What happened, is there an ordinary explanation, what to check next |

The bundle is kept to about 16,000 characters. Context comes from `skills.py`, chosen by detector: parent and child
processes, authentication events, network connections, persistence file changes and web requests.

### The call

`POST /api/chat` to Ollama with model `qwen3.5:latest` by default, a JSON schema as `format`, temperature 0.1,
`num_ctx` 8192, `num_predict` 900, thinking off, and a 600-second timeout.

Log text goes in only as JSON data, and the system prompt says to treat it as untrusted.

### Accepting the answer

Checked in this order. The first failure rejects the whole answer.

| Check | Error |
| --- | --- |
| It is a JSON object | `the answer is not a JSON object` |
| `severity` is a known level and `confidence` a number | `the answer's severity or confidence is not usable` |
| `supporting_event_ids` holds at least one integer id from the bundle | `the answer cites none of the events it was given` |
| `summary` and `hypothesis` are non-empty text | `the answer has no summary` (or `hypothesis`) |

A confidence above 1 is read as a percentage. Ids sent as text (`"123"`) do not count. `needs_review` is true unless
the model says `false`.

## Posting and what Watchpost does with it

`findings.finding` builds the finding from the candidate, with up to 60 evidence events. Severity is the higher of the
score's and the model's. `analysed` is true only when the analysis covers all the signatures the candidate now has. So
after new evidence, an old analysis can still be shown, marked not analysed.

Watchpost matches on the fingerprint:

- **New:** created as `open`.
- **Same events:** updated, and your status stays.
- **New events:** updated and set to `open`. A previous verdict is cleared.

A finding you closed (dismissed, resolved or normal) is not sent to the model or posted again while it has no newer
events. If a waiting candidate was closed and then gains events, it is queued again.

If Watchpost refuses a finding with `400`, it is dropped and logged as `refused`. On any other error it is kept and sent
again.

Findings linked to alerts are listed on the Agent page only while alert investigation is on.

## Retries and failures

| What happened | Counts as a try | Uses budget | Next |
| --- | --- | --- | --- |
| Answer rejected by the checks | Yes | Yes | Wait 2 min, then 4 min. `failed` after the third |
| Timeout, Ollama error, reply that is not JSON | Yes | Yes | Same |
| Ollama not running, or model not installed | No | No | Ask again after about 60 s, without limit |
| Watchpost unreachable | No | No | Back off 15 s per failure, up to 5 min |

The waits are minimums. A retry runs on the first cycle after it is due that covers its score, so under 80 it waits for
a full cycle. The hourly and daily budgets can delay it further.

### What does and does not retry a candidate

| Action or event | Effect |
| --- | --- |
| Nothing, agent running | Retries by itself, up to three tries in total |
| **Run now** | Runs a full cycle. It does not skip the wait, and does not retry `failed` ones |
| Pause | No retries until resumed |
| **Use the model** turned off | Due candidates are marked `completed` and dropped from the queue |
| Dismiss, resolve or mark normal | No more retries |
| Agent restart | `failed` and `investigating` go back to `queued` with tries reset. `retry_pending` keeps its count |
| New kind of evidence | Queued again with tries reset |
| 7 days without the candidate being saved | The agent deletes it. The finding stays in Watchpost, and a restart cannot retry it |

A retry that succeeds posts the finding again with the analysis. A retry that fails posts nothing new.

A failed window review is different: it has no try count, and it runs again on a later full cycle within the budget.

## Stored state

`data/agent.db` (the agent's own, separate from Watchpost's database):

| Table | Holds |
| --- | --- |
| `meta` | Cursor, last Run now, review digests |
| `events` | A rolling copy of recent events (7 days) |
| `seen`, `hosts` | First-seen facts for baselines |
| `candidates` | Investigations, their status, tries and analysis |
| `alerts` | Which alerts were taken in, and their event count |
| `usage` | Model calls and tokens, for the budgets |
| `audit` | The activity log, sent to Watchpost with each run report |
| `noted` | What was already logged or noted, so it is said once |

To see why a finding was not analysed, look for `model_error` or `model_unavailable` on the Agent page's activity
timeline, or in the `audit` table.

## Settings

Set on the Agent page and read at each check.

| Setting | Default |
| --- | --- |
| `interval_minutes`, `fast_poll_seconds`, `lookback_minutes` | 5, 30, 30 |
| `score_threshold`, `immediate_score` | 50, 80 |
| `llm_enabled`, `model` | on, `qwen3.5:latest` |
| `max_model_calls_per_hour`, `max_tokens_per_day` | 12, 200000 |
| `telemetry_enabled`, `alerts_enabled`, `window_review` | on, off, off |
| `alert_min_severity` | `high` |
| `include_synthetic` | off |

The scores in this document that read "50" and "80" follow `score_threshold` and `immediate_score`.

## Limits and gaps

- The model's raw reply is not stored, so the cause of a rejected answer cannot be read back.
- Parent processes are inferred from the latest earlier program with that PID, because auditd records no start time.
- Events that Process Log Exclusion drops, or traffic aggregation only counts, are invisible to the agent.
- A small local model can be wrong or overconfident. Check the evidence.
- The agent [README](../README.md) says findings are retried three times if Ollama is down. The code does not count
  those: it waits for as long as it takes. For rejected answers it makes three tries in total.
