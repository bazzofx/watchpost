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
through learning, its reporting state (**reporting** / **late** / **silent** /
**offline**), a
**demo** badge for synthetic endpoints, and "last log <time>". Under it, one
line per **log source** with the source name and its event count in the last 24
hours. The footer shows the learning **stage** and any findings in the learning
pool / exceptions.

- **Logs without an endpoint** — a separate card lists logs that name no host
  (for example an nginx access log). A source whose name starts an endpoint's
  name joins that endpoint when the same API key sent both.

### The endpoint page

- **Header** — `Learning / Endpoint: <host>`, the stage, the host's state, "last
  log", events in 24 hours, a **Risk and history** link to `#entity/host/<host>`,
  and the stage's button (such as **Finish learning**).
- **Stage bar** — **Start Learning**, **Learning**, **Mark as Completed** and
  **Ready**, with the current one marked. An admin can press the next stage to
  move there (it asks first), or **+ Learn again** after learning has ended.
- **Suggested whitelist entries** (during review) — Watchpost's suggestions, each
  tagged **looks normal** or **check first**.
- **Connections Whitelist** — stops alerts; the connections are still logged and
  saved. Two panels, stacked on a narrow screen.
  **Learning pool** (left) holds what would have been alerts during learning;
  each undecided entry has **Approve** (opens the whitelist form), **Alert** and
  **Remove**. **Whitelisted connections** (right) are the endpoint's active
  whitelist entries.
- **Process Log Exclusion** — excluded processes are dropped from the logs and
  not saved. **Learning Pool** (left) has three tabs:
  **Behaviour groups**, **Discovered processes** and **Process log exclusions**.
  **Excluded commands** (right) lists the active exclusions, with
  **+ Add command**. See below.
- **Logs it sends** — per-source status.
- **Audit events** — operation counts and the newest audit events.
- **Log events** — the newest events from every log. Each list on the page shows
  five rows; scroll it to read up to 20 events.

## Pause alerts for one endpoint

Two buttons beside **Play back** on the Endpoints page (and at the top of an
endpoint's page) turn one kind of alert off for that endpoint. Admins only. A
crossed-out, highlighted icon and a label on the card mean the alert is off;
press again to turn it back on.

| Button | Stops | Use it when |
| --- | --- | --- |
| Bell | `log_source_silent` ("Log source went silent") | The server is switched off on purpose. |
| Globe | `server_egress_new_dest` ("Server reached a new external destination") | The server is expected to reach many new hosts, for example during updates or a deployment. |

Logs are still collected and every other rule still alerts. A host first reached
while the globe is off never alerts, also after you turn it back on. Alerts
that already exist stay open.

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
   Only the admin's decisions apply: **Add exception** or **Approve** (with a reason and
   expiry), or **Remove** to drop a finding without an exception.
4. **Mark as ready** — empties the pool (including undecided findings), keeps
   the exceptions, and gives the endpoint the **Learned** badge. Anything
   removed or undecided will alert again if the rule fires.

You can also **Alert** a pool entry (analyst/admin) to turn a specific
finding into a real alert, and **+ Add exception** by hand at any stage.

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

### Combine addresses into subnets (admin)

**Suggestion normalization**, above **Whitelisted connections**, suggests how to
shorten the list. Addresses that share their first three numbers, rule, port and
source become the smallest subnet that holds them all.

1. Press **Suggestion normalization**. Nothing changes yet.
2. Check each row: the new entry, what it replaces, and the **extra addresses
   allowed**, which are in the subnet but were not in your list.
3. Untick any you do not want, type a reason, and press **Apply**.

**Remove the entries being replaced** is ticked: applying adds the subnets and
ends the replaced entries (the audit log keeps them). Untick it to add the subnets
and keep the old entries too; a subnet already listed is not suggested again. When the replaced entries expire on different dates, the new one takes
the earliest. Entries that already name a network are left alone.

The same suggestion for any list of addresses, printed only:

```
python scripts/normalize_ips.py ips.txt
```

## Right-click menu

Right-click a log row (Hunt, Events, an alert's evidence, an endpoint's latest
logs), an alert in the queue, a learning pool entry or a learned command. A ring
of actions opens around the mouse: move toward one and click. Each direction
means the same on every row, and an action that does not apply is greyed out.
From the keyboard, press **Shift+F10** on a row, then use the arrows or 1–8.
Shift+right-click opens the browser's own menu.

**Add exception** opens the usual form, filled from the log. An endpoint
exception hides matching **findings**; the logs are still stored. Only excluding
a command under process behaviour learning stops storage.

## Process behaviour learning

A server runs the same programs all day: health checks, cron jobs, agents.
This feature learns them and, once you approve, **stops storing them**.

It is a different thing from learning mode above:

| | Learning mode | Process behaviour |
| --- | --- | --- |
| What it learns | Rule findings (would-be alerts) | Programs that run |
| Started with | **Start learning** | **Start process learning** (Process Log Exclusion section) |
| What an exception does | Hides the alert; the log is stored | Drops the log before storage |

### Before you start

The agent must record executions: it was installed with `-execve`. Check on the
server:

```bash
sudo auditctl -l | grep wp_exec
```

Two lines mean it is on. Nothing else changes on the server.

### Steps (admin)

1. Open the endpoint and press **Start process learning**. It runs for 7 days,
   or until you press **Finish process learning**. All logs are still stored.
2. Under **Discovered processes**, check each command, its user and how often it
   ran.
3. Press **Approve** on a routine command, or tick several, then give a reason
   and press **Approve and stop storing**. The expiry is optional: blank or 0 never expires.

   Programs that can run other code, such as `find`, `awk` or `env`, also ask
   you to confirm that you know what they run. **Reject** keeps storing a command and deletes it from the list; it returns if it runs while learning is still on. Bulk **Approve and stop storing** and **Reject** are there only while learning runs; the tick boxes stay, for **Analyze with AI**.
4. **Process log exclusions** lists what is approved and how many events each one
   has dropped. **Disable** or **Remove** takes effect with the next upload.

### Analyze with AI

An admin can ask the local model for a second opinion before approving.

1. Under **Discovered processes**, tick the commands. Ticks in the Candidate,
   Review and Keep lists are all sent.
2. Press **Analyze with AI**, to the right of those three tabs.
3. Each command shows **AI: N% safe to exclude** with a one-sentence reason.
   100% means the model sees no alert visibility lost, 0% that excluding it
   would hide an attack. Green is 80% or more, amber 50% or more, else red.

The model gets the command, its program, parent, folder, user, run count, the
built-in advice and warnings, and the titles of this server's alerts. It is
**advice only**: nothing is excluded until you approve it. A small local model
can be wrong, and command lines are log data that an attacker can write, so
check a high rating against the command itself.

It uses the Ollama model chosen in the agent's settings, on this machine. Eight
commands go at a time, so a long selection takes a while. Ratings stay until the
page is reloaded.

### Keep, Review, Candidate

Every discovered process carries advice. Candidates are listed first.

| Advice | Meaning | Examples |
| --- | --- | --- |
| **Keep** | Always stored. It cannot be approved. | `sudo`, `sh`, `bash`, `python`, `perl`, `runc`, `curl`, `ssh`, `iptables`, `chmod`, `useradd`, `systemd-run` |
| **Review** | Look closer before approving. Also every program that is not in the table. | `systemctl`, `cron`, `dpkg`, `nginx`, `postgres`, `tar`, `ip` |
| **Candidate** | Safe to consider, if the user, arguments and origin are what you expect. | `pg_isready`, `redis-cli ping`, `uname`, `id`, `sleep`, `ps` |

Candidate never approves anything by itself. A Candidate seen only once, started
by a web or database server, or installed outside a system folder shows as
Review. The full table is on the card under **Recommendation guide**; to change
it, edit `watchpost/process_recommendations.json` and restart Watchpost.

Some executions are never dropped and say **Always stored** with the reason:
for example a program in `/tmp`, a failed command, or one typed in a terminal.

**A dropped event is gone.** Hunt, reports and rules added later cannot see it.
Approve narrow, well understood commands only. The full list of rules and limits
is in the [reference](../../REFERENCE.md).

### Check that it works

Run a harmless command the way a background job would (no terminal), a few
times:

```bash
for i in $(seq 5); do sudo systemd-run --quiet --wait /usr/bin/uname -s; done
```

1. During learning, `/usr/bin/uname -s` appears under **Discovered processes**.
2. Finish learning and approve it.
3. Run the same line again. The **Suppressed** number of that exception goes up
   by 5, and Hunt shows no new `uname` event.

Running `uname` directly in your shell does not test this: commands typed in a
terminal are always stored.

To see what the server recorded and whether the agent is running:

```bash
sudo ausearch -k wp_exec -c uname -ts recent -i | tail -n 20
```

```bash
systemctl status watchpost-shipper --no-pager
```

## Offline endpoints

A server that stops sending stays on the list. Events are moved out of the
database after the retention period (3 days by default), and the endpoint then
shows as **offline**, with the time of its last log and no events in the last 24
hours. Its page still opens, and its learning and exceptions are kept. It goes
back to **reporting** as soon as it sends again. To take it off the list, use
**Remove endpoint**.

After upgrading, endpoints that had already disappeared come back within about a
minute of the restart, read from the retention archive files still on disk.
Endpoints whose archives were already deleted cannot be recovered.

## Remove endpoint (admin)

**Remove endpoint** on an endpoint's page cleans up a machine that is gone or
was only a test. It permanently deletes the machine's **events**, alerts built
only on it (with their notes and playbooks), incidents left empty, and its
learning and exceptions. An alert that also holds another machine's events
stays, with less evidence. The removal is written to the audit log. If the
machine sends again it is back as a **new** endpoint — to stop it for good,
remove its agent too.

## Understanding the Results

- **Reporting state** (reporting / late / silent / offline) reflects how recently the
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
- **A process you approved is still stored** — its arguments may change each
  time (for example `runc exec` uses a new temporary file), or one of the
  "Always stored" reasons applies. Only an exact match is dropped.
- **The Process behaviour card says to restart** — the running server is older
  than the page.
- **An endpoint keeps alerting on normal behaviour** — check the learning pool
  and add an exception, or increase the learning period next time.
