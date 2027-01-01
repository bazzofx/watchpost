# watchpost-agent architecture: overview

How the agent turns log events into findings. The full rules, numbers and edge cases are in
[detailed.md](detailed.md).

Written 2027-01-01 from the working tree, including changes not yet committed.

## What it is

A separate Python program (standard library only) that reads Watchpost's events over its API, looks for signs of
malicious activity, asks a local Ollama model about them, and writes findings back to Watchpost's **Agent** page.
It is advisory: it changes nothing on any host.

The split that matters: **code decides what is looked at, the model only explains it.** The model has no tools, cannot
dismiss a lead and cannot lower a severity.

The one exception is the optional window review (off by default), where the model can raise something no detector
found.

## The path from event to finding

```mermaid
flowchart TD
    E[Watchpost events] --> P[Pull and cache]
    P --> D[Detectors: six checks]
    A[Watchpost alerts, off by default] --> C
    D --> F[Filters: exceptions, existing alerts, analyst memories]
    F --> C[Candidate: leads merged into one investigation]
    C -->|score below 50| N[Notebook note, no finding]
    C -->|score 50 or more| M[Ask the model]
    M -->|answer accepted| OK[Finding: analysed]
    M -->|answer rejected or model down| NO[Finding: not analysed]
    NO -->|retry| M
    OK --> W[Agent page]
    NO --> W
```

| Word | Meaning |
| --- | --- |
| Lead | One hit from one detector, with a score and a reason |
| Candidate | One investigation: the leads that belong together. Kept in the agent's own database |
| Finding | What the agent posts to Watchpost for a candidate. The same candidate updates the same finding |
| Notebook note | Something too weak to be a finding |

## 1. Detect

Every 30 seconds the agent pulls new events and runs the detectors over the last 30 minutes of them. The Agent page
calls detectors **Powers**.

| Detector | Fires on | Score |
| --- | --- | --- |
| `service_shell` | A service account or server program starts a shell or network tool | 80 shell, 90 network tool |
| `suspicious_command` | Known attack command lines, or a program run from a temporary folder | 65 to 90 |
| `rare_program` | A program or `sudo` command this host has never run (after 24 h of history) | 30 to 55 |
| `login_then_change` | 3 or more failed logins, and what followed | 35 to 90 |
| `persistence_change` | Accounts, SSH, cron, services, security settings, firewall, kernel | 50 to 75 |
| `exec_then_egress` | A network tool, then a first-time destination within 120 s (after 24 h of history) | 55 |

## 2. Group and score

Leads on the same host join one candidate when they share events, or belong to the same session or process group
within the lookback. The candidate's score is its strongest detector score, plus 10 for each further detector that
fired, up to 100.

| Score | Severity | What happens |
| --- | --- | --- |
| Below 50 | none | No finding. A notebook note |
| 50 to 74 | medium | Finding, handled on the full cycle (every 5 minutes) |
| 75 to 79 | high | Finding, handled on the full cycle |
| 80 to 89 | high | Finding, handled on the next check (30 seconds) |
| 90 to 100 | critical | Finding, handled on the next check |

## 3. Ask the model

The agent sends a bounded JSON bundle: why the lead was selected, the events, some context around them, how usual the
programs are on that host, and what analysts said about similar activity. The answer must be JSON and must cite at
least one of the event ids it was given, or it is rejected.

## 4. Post the finding

A finding is posted whether or not the model answered.

| | Analysed | Not analysed |
| --- | --- | --- |
| Summary | The model's | The detector's latest reason |
| Hypothesis, alternatives, next steps | The model's | Empty |
| Confidence | The model's | 0 |
| Severity | Higher of score and model | From the score |
| Evidence, detectors, reasons | Yes | Yes |

## When the model's answer is rejected

1. A detector flags something, and its candidate scores 50 or more.
2. The agent asks the model about it.
3. The answer fails the checks, for example `the answer cites none of the events it was given`. The finding is posted
   **not analysed**, with the evidence and the detector's reason.
4. While the agent is running and not paused, it retries by itself. There are **three tries in total** (the first one
   and two retries), about 2 and then 4 minutes apart or later. You do not need to press anything. Closing the finding
   stops the retries.
5. If a retry succeeds, the analysis is added to the same finding. An open finding stays open.
6. If all three tries fail, the finding stays not analysed until one of these queues it again:
   - the agent restarts, while it still holds the candidate (7 days), or
   - the candidate gains a **new kind of evidence**, which gives it three fresh tries.

A model that is not running is different: that is not a try, and the agent asks again about every minute for as long as
it takes.

See [Retries](detailed.md#retries-and-failures) for the other cases.

## Your 5 current cases

Read from `data/agent.db` on 2027-01-01 at about 14:05 (the agent's times are UTC):

- 5 candidates are `failed` with 3 tries used. They have no analysis.
- Their errors were all `the answer cites none of the events it was given`.
- They are `persistence_change` (two, score 60), `service_shell` (two, score 80) and `rare_program` with
  `service_shell` (one, score 90).
- The score 90 one has four errors in the log, because new evidence gave it fresh tries.

The agent does not store the model's raw reply, so why it cited no events is **not known**.

## Related

- [User guide](../../docs/user-guide/operations/agent.md)
- [Agent README](../README.md)
