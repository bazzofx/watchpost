# Alerts

**Overview**

An **alert** is the result of a detection rule firing: it groups the matching
events (called **evidence**) behind a single finding. The **Alerts** view is
where you monitor the queue, read the evidence, and work an alert to a verdict.

**Purpose**

Alerts turn raw events into something an analyst can act on. The alert page
joins the rule's explanation, the exact evidence, the surrounding half-hour of
context, notes and activity — everything needed to decide whether the finding
is a real problem.

**How to access**

Click **Alerts** in the **Investigate** group, or open `#alerts`. Open a single
alert at `#alerts/<id>`.

## Interface Overview — the queue

The queue has a **Time range** picker (**1h / 24h / 7d / 30d / Custom**), a
**Filters** toggle and KPI cards:

| Control | Options |
| --- | --- |
| **Status** | Active (open or investigating) · Open · Investigating · Resolved · All |
| **Severity** | Critical and high · Critical · High · Medium · Low · Any |
| **Filter** | Applies the chosen filters; **Reset** clears them. |

- The default working queue is **open critical and high**.
- KPI cards show **Total alerts**, per-severity counts and **Avg. time to
  investigate**.
- Charts show **Alerts trend**, **By severity** (donut) and **Top alert
  sources**.

**The queue table** lists: Select (checkbox), Severity, Alert, Rule, Status,
Events, Last seen. Rows are clickable. Unresolved alerts past their SLA target
show an **SLA: … overdue** badge.

**Active incidents** (a collapsible panel) lists currently open incidents with
their kill-chain tactics — the avenue from an alert to its incident.

**Bulk resolve** (analyst/admin): tick checkboxes and press **Resolve
selected…** to resolve several alerts at once with a shared verdict. Viewers
see the checkboxes but no resolve control.

## Interface Overview — the alert page

The header shows the severity pill, status, title, and **Why this fired** —
the rule's own plain-English explanation — followed by the **Rule** (linked to
its card in Rules & review), its **MITRE ATT&CK** techniques and **Assets**.

**Actions (analyst/admin):**

- **Start investigating** (when open) — moves the alert to investigating.
- **Resolve…** (when not resolved) → opens the resolve dialog.
- **Reopen** (when resolved).
- Admin only: **Add exception to endpoint…** when the evidence names a host —
  adds an endpoint tuning exception for the rule (see
  [Endpoints](../operations/endpoints.md)).
- Every role can download **Report (PDF)** and **Report (Markdown)**.

**Response playbook card** — an ordered list of steps for this kind of alert
(see below).

**Evidence** — the events that triggered the rule. User, source IP and host are
entity links. A **listed** pill marks a source IP on a threat-intel feed.

**Related timeline** — every stored event involving these IPs or accounts from
30 minutes before to 30 minutes after. Highlighted rows are the evidence.

**Details** — Alert id, Group key, First/Last seen, **Times triggered**,
**Alert raised**, **Last triggered**, Assignee, Acknowledged, Verdict, Resolved.

**Notes** — analyst notes. To add one, type in the box and press **Add note**
(analyst/admin).

**Activity** — the event history for the alert (status changes, notes, etc.).

**Root cause graph.** The alert and incident pages draw who acted, the affected
system, each alert and what its evidence points at. It is a free canvas: scroll
(or pinch) to zoom toward the pointer, drag to move around, and use the **+**,
**−** and **⟲** (reset view) buttons. With the graph focused, the arrow keys move,
**+**/**-** zoom and **0** resets. Selecting a node still highlights its alert.

## How to Use — work an alert

1. Open **Alerts**, optionally filter the queue, and click an alert row
   (keyboard: `j`/`k` to move, `Enter` to open).
2. Read **Why this fired** and scan the **Evidence**.
3. Check the **Related timeline** for context the rule did not count.
4. Press **Start investigating** (or `a`).
5. Add investigation notes in the **Notes** card.
6. When finished, press **Resolve…** (or `r`), choose a **Verdict**:

   | Verdict | Meaning |
   | --- | --- |
   | True positive | Real malicious activity. |
   | False positive | The rule fired on legitimate activity. |
   | Benign | Real but expected / authorized. |

7. Optionally add a **Resolution note**, then press **Resolve**.

### Assigning

An analyst/admin can assign an alert to an analyst or admin account using the
API (`POST /api/alerts/<id>/assign`). Assignment changes ownership only — it
does not count as an acknowledgement and does not change the status.

## Repeated alerts

While an alert is open or under investigation, the same detection does not raise
a second one. The existing alert counts it: **Times triggered** goes up,
**Last triggered** is updated and **Activity** records when.

- **Silent log source:** the same source on the same host is a repeat.
- **Other rules:** a repeat has the same hosts, event types, addresses,
  destination ports, accounts, programs, commands, requests and threat listings.
  Times, process ids and source ports are ignored. Data-transfer alerts also
  compare the size.
- Anything different raises a new alert, and so does a repeat after the alert is
  resolved.
- Activity that simply carries on within the rule's time window still extends
  the alert, as before, and does not add to the count.
- A verdict on a repeating alert counts once per trigger when Watchpost suggests
  rule tuning.

## Response playbooks

Every alert gets a playbook: a list of steps for that kind of alert. Each step
is one of three kinds; the alert page shows their state:

| Step kind | Who does it | Example |
| --- | --- | --- |
| **automatic** | Watchpost, when the alert is created | Gather context (prior alerts for the same subject), notify a response channel. |
| **manual** | You, outside Watchpost | Mark the step **Done** or **Skip…** (with a reason); a completed step can be **Reopen**ed. |
| **action** | Your own automation | **Block the source address**, **Disable the account**, **Isolate the host**. |

For an **action** step, choose a **Target (from this alert's evidence)** and
give a **Reason**; Watchpost posts the request to the webhook you configured.
**Watchpost never carries out the action itself** — "done" means the request
was delivered, not that anything was blocked. Nothing is sent unless an
operator configured `SIEM_PLAYBOOK_WEBHOOK_URL`, and synthetic alerts are never
sent.

An alert created before playbooks existed shows no steps until an analyst
presses **Start its playbook**.

## Understanding the Results

- **Evidence is the stored events for the alert** — the same normalized rows you
  see in Events and Hunt.
- **Group key** is how the rule deduplicates alerts (merge overlapping findings
  into one open alert). It is *not* how incidents are built.
- A **verdict** (`true_positive`, `false_positive`, `benign`) feeds the rule
  performance tracking and the noise lab.

## Related Features

- [Incidents](incidents.md) — related alerts correlated into a case.
- [Rules & review](../detection/rules-and-review.md) — open the firing rule.
- [Entities](entities.md) — click a user/IP/host for its risk.
- [Hunt](hunt.md) — pivot into more context.

## Troubleshooting

- **"No alerts match these filters"** — the queue is filtered; reset to widen.
- **Report download fails for a viewer** — see viewer role limits; reports are
  available to all roles, but if viewer masking is on the report is rendered
  from the masked model.
