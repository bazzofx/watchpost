# Endpoints

**Overview**

The **Endpoints** page lists every **host** that sends logs to Watchpost and
what it sends. It also provides **learning mode**: a way to teach Watchpost what
a new machine's normal behaviour looks like before it starts raising alerts.

**Purpose**

A brand-new server produces findings that are just its normal activity — a
backup job, a monitoring agent, an admin's script. Endpoints lets you review
that "noise" before it becomes alerts, keep per-endpoint tuning exceptions, and
spot a host that has stopped reporting.

**How to access**

Click **Endpoints** in the **Operations** group. A machine's own page is at
`#endpoints/<host>`.

## Interface Overview

### The endpoints list

Each endpoint card shows the **host name**, a **Learned** badge when it has been
through learning, its reporting state (**reporting** / **late** / **silent**), a
**demo** badge for synthetic endpoints, and "last log <time>". Under it, one
line per **log source** with the source name and its event count in the last 24
hours. The footer shows the learning **stage** and any findings in the learning
pool / exceptions.

- **Logs without an endpoint** — a separate card lists logs that name no host
  (for example an nginx access log). A source whose name starts an endpoint's
  name joins that endpoint when the same API key sent both.

### The endpoint page

- **Header** — the host, its state, stage and demo pills, "last log", events in
  24 hours, and a **Risk and history** link to `#entity/host/<host>`.
- **Learning card** — a three-step **Learning → Review → Ready** diagram and the
  stage-specific actions.
- **Suggested exceptions** (during review) — Watchpost's suggestions, each
  tagged **looks normal** or **check first**.
- **Learning pool** — what would have been alerts during learning, with its
  decision state.
- **Exceptions** — the endpoint's active tuning exceptions.
- **Logs it sends** — per-source status.
- **Audit events / Latest events** — host-telemetry and recent event lists.

## Learning mode

Learning collects a new endpoint's findings for review instead of alerting:

1. **Start learning** (admin, 1–30 days, default 7). Logs are stored as usual
   and every rule still runs, but a finding built on this endpoint's logs goes
   to its **learning pool** — it creates no alert, incident or playbook.
2. **Finish learning** (or let the time run out). New findings alert again.
   Pool entries are **not** released as alerts on their own.
3. **Review** — Watchpost compares the pool with the endpoint's logs and
   earlier alerts and **suggests exceptions**:
   - **looks normal** — seen on two days or in three findings.
   - **check first** — on a threat list, matching an alert closed as a true
     positive, from the internet, or seen on one day only.
   Only the admin's decisions apply: **Add exception** (with a reason and
   expiry), or **Remove** to drop a finding without an exception.
4. **Mark as ready** — empties the pool (including undecided findings), keeps
   the exceptions, and gives the endpoint the **Learned** badge. Anything
   removed or undecided will alert again if the rule fires.

You can also **Raise as alert** a pool entry (analyst/admin) to turn a specific
finding into a real alert, and **Add exception** by hand at any stage.

### What to know

- **A real attack during learning does not alert.** Read the pool while learning
  runs; a host already compromised will teach Watchpost the attacker's
  addresses.
- Exceptions apply to **one endpoint and one rule**, expire after at most 90
  days, and are added directly by an admin (they do not need a change request,
  but each is in the audit log).
- `log_source_silent` always alerts regardless of learning — use a maintenance
  window for planned silence.
- `data_exfil_volume` takes its exceptions on the **Rules** page instead.

## Remove endpoint (admin)

**Remove endpoint** on an endpoint's page cleans up a machine that is gone or
was only a test. It permanently deletes the machine's **events**, alerts built
only on it (with their notes and playbooks), incidents left empty, and its
learning and exceptions. An alert that also holds another machine's events
stays, with less evidence. The removal is written to the audit log. If the
machine sends again it is back as a **new** endpoint — to stop it for good,
remove its agent too.

## Understanding the Results

- **Reporting state** (reporting / late / silent) reflects how recently the
  endpoint sent logs by *arrival* time. A silent endpoint is worth attention and
  links to its events via the same links as log source health.
- The **Learning** pill shows the current stage: **Not learned**, **Learning**
  (until <end>), **Ready to review**, or **Ready**.
- **Event counts are for the last 24 hours.**

## Related Features

- [Health](health.md) — log source health and maintenance windows.
- [Alerts](../investigate/alerts.md) — the **Add exception to endpoint…** action on an alert page.
- [Ingest](ingest.md) — how logs arrive.

## Troubleshooting

- **"No endpoint has sent logs yet"** — no host has sent anything; install an
  agent from the Admin page or ingest manually.
- **An endpoint keeps alerting on normal behaviour** — check the learning pool
  and add an exception, or increase the learning period next time.
