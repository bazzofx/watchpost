# Incidents

**Overview**

An **incident** is a group of related alerts that Watchpost correlates because
their evidence shares a source IP, account or host. Incidents put a multi-stage
attack into one case with a visible kill chain.

**Purpose**

A brute-force attack, a suspicious login and a privilege escalation might each
produce their own alert. Sitting in separate rows they look unrelated; grouped
into one incident they tell a single story. Incidents are what you escalate and
ultimately resolve rather than a pile of alerts.

**How to access**

Click **Incidents** in the **Investigate** group, or open `#incidents`. Open a
single incident at `#incidents/<id>`.

## How correlation works

- After each detection run, alerts whose evidence shares a source IP, account
  or host **within 30 minutes** are grouped into an incident.
- A new incident needs **two related alerts** or **one critical alert**. A
  single alert below critical stays an alert.
- An incident lists its **kill-chain stages** (the ATT&CK tactics in order) and
  is **raised one severity level** when it spans three or more tactics
  (shown as an **escalated: 3+ tactics** pill).

**Correlation rules.** On top of that grouping, five correlation rules
recognize multi-stage shapes that matter more than their parts — for example a
scan then an attack from one source, or a password attack then a suspicious
login. The stages may be up to **24 hours** apart and must share the same
source address or account (never just the same host). An incident that
completes one of these rules lists it and is raised to at least that rule's
severity. These patterns are built in and cannot be edited from the interface.

## Interface Overview — the board

The incident board shows three columns — **Open**, **Investigating**,
**Resolved** — each listing up to 50 cards sorted by severity then last seen.
Each card shows the severity tag, a title (the kill-chain path plus up to
three entities), an alert count, and tactic/technique tags.

> If the live correlation engine is not ready, the board falls back to grouping
> alerts by status and notes that incidents are still pending.

## Interface Overview — the incident page

- **Header** — a severity pill, status, optional **escalated: 3+ tactics** pill,
  and the incident title.
- **Actions (analyst/admin)** — **Start investigating**, **Resolve**, **Reopen**
  (analysts resolve incidents directly — there is no verdict picker on an
  incident).
- **Downloads (all roles)** — **Report (PDF)**, **Report (Markdown)**,
  **Case timeline (JSON)** and **Case timeline (Markdown)**.
- **Kill chain** — an ordered list of every tactic; filled stages fired in this
  incident, dim stages were not observed. Technique ids sit under the stage
  that produced them.
- **Correlation rules matched** — the named multi-stage shape (when one fired),
  with the alerts that completed it.
- **Alert timeline** — the linked alerts in order.
- **Evidence** — the underlying events. User/source-IP/host are entity links.
- **Details** — Incident id, first/last seen, the correlation rule sentence,
  and the involved source IPs, accounts and hosts (entity links).
- **Assets involved** — inventoried systems this incident reached.
- **MITRE ATT&CK** — the incident's techniques grouped by tactic.

**Root cause graph.** The alert and incident pages draw who acted, the affected
system, each alert and what its evidence points at. It is a free canvas: scroll
(or pinch) to zoom toward the pointer, drag to move around, and use the **+**,
**−** and **⟲** (reset view) buttons. With the graph focused, the arrow keys move,
**+**/**-** zoom and **0** resets. Selecting a node still highlights its alert.

## How to Use

1. Open **Incidents** and click a card (keyboard: `j`/`k`, `Enter`).
2. Read the **kill chain** to see which stages of the attack actually fired.
3. Review the **Alert timeline** and **Evidence**.
4. Check **Assets involved** for any critical or sensitive systems hit.
5. As an analyst, press **Start investigating**, then **Resolve** when done
   (there is no verdict — resolve closes the incident).
6. Download a **Report (PDF)** or the **Case timeline (Markdown)** to share.

## Understanding the Results

- Two existing incidents are **never merged**; new alerts join an open incident.
- The incident's severity is the highest alert severity, **raised one level**
  when the incident spans 3+ tactics (or when a correlation rule requires more).
- Account and host values fold ASCII letters only (`WEB01` and `web01` are one
  host); source IPs stay exact.

## Related Features

- [Alerts](alerts.md) — the alerts that make up an incident.
- [Graph](graph.md) — visualize how alerts link into incidents.
- [Entities](entities.md) — risk behind the incident's actors.
- [Coverage](../detection/coverage.md) — the ATT&CK techniques involved.

## Troubleshooting

- **The board shows only alerts** — the correlation engine has not produced
  incidents yet; refresh and give detection a run (analyst can press
  **Run detection**).
- **A single medium alert does not open an incident** — that is expected; an
  incident needs two related alerts or one critical alert.
