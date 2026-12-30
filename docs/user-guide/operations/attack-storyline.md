# Attack Storyline

**Overview**

The **attack storyline** is a scripted, **synthetic** intrusion that Watchpost
replays in real time. It walks through a six-stage attack — reconnaissance,
credential attack, foothold, escalation, lateral movement and cloud, and
exfiltration — and you watch the alerts, incidents and dashboard update live.

**Purpose**

It is a living demonstration: instead of static demo data, the storyline shows
the *pipeline* working — events arriving, rules firing in order, and
correlation folding them into one incident — while the dashboard updates.

**How to access**

Open **Admin → Attack storyline** (the card in the Admin view), or start
**Load demo data** for a full lab. The storyline runs in the background; the
status strip shows the current **Storyline** stage while it runs.

## Interface Overview

- **Speed** — a choice of replay speed:
  - **Real time (2 min)**
  - **2x (1 min)**
  - **10x (12 s)**
  - **Instant**
- **Start storyline** — begins the replay.
- **Stop** — ends it early.
- **Status** — `Running — stage <s> · <n>%` (or `Idle`), plus a count of events
  sent and alerts raised.

## What the storyline does

1. A web scanner and a port sweep from an external address.
2. A credential attack (password spray then brute force) against an account.
3. A login with the cracked password.
4. Privilege escalation and a new local account.
5. A move to another host and cloud IAM changes by that new account.
6. Bulk storage reads and large outbound transfers.

Ten detection rules fire in order, and correlation folds them into **one**
Reconnaissance → Exfiltration incident.

## Understanding the Results

- **Everything is labeled synthetic** and uses RFC 5737 documentation addresses
  — it cannot trigger real automation, and it is not real traffic.
- The same replay can run unattended on a timer with `SIEM_DEMO_LOOP=<minutes>`
  so a public demo never sits empty.
- All demo/storyline events are dated on the latest weekday before today (UTC),
  so `last:7d` hunts still cover them.

## Related Features

- [Dashboard](../monitor/dashboard.md) — watch the storyline land on the map and incident board.
- [Ingest](ingest.md) — replay single scenarios one at a time.
- [Incidents](../investigate/incidents.md) — the final correlated incident.

## Troubleshooting

- **The storyline shows "Idle"** — it is not (or no longer) running; press
  **Start storyline**.
- **Alerts appear but no incident** — correlation needs two related alerts or
  one critical alert; the full storyline normally produces one incident.
