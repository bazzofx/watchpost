# Metrics

**Overview**

The **Metrics** view (`#overview`, labelled **Metrics** in the navigation) is
the numeric summary of what Watchpost is handling. Where the dashboard shows
"right now", Metrics shows the accumulated numbers.

**Purpose**

Metrics answer questions like "how many alerts are we resolving, and how
fast?", "which rules produce the most false positives?" and "how old are our
open alerts?". It is the view for measuring analyst performance and rule
quality.

**How to access**

Click **Metrics** in the **Monitor** group of the side rail.

## Interface Overview

**Top row (KPIs)**

| Label | Meaning |
| --- | --- |
| Awaiting investigation | Open (not yet investigated) alerts. |
| Investigating | Alerts currently being worked. |
| Resolved | Alerts closed as resolved. |
| Mean time to resolve | Average minutes from creation to resolution. |
| Synthetic events | Count of events flagged synthetic (`synthetic=1`). |

**Activity — 24 hours ending at the newest event**

A bar chart of events per hour, with **other events** vs **failed logins**
shown separately. The window ends at the *newest stored event*, not at the
wall clock, so replayed demo data keeps its meaning.

**Grid of cards**

- **Open alerts by severity** — critical / high / medium / low counts.
- **Alerts by rule (all time)** — stacked counts per rule.
- **Top failed-login sources** — source IPs by failure count.
- **Most targeted accounts** — accounts by failure count.
- **Analyst verdicts** — true positive / false positive / benign counts.
- **Events by type** — event-type distribution.

**SOC metrics**

- **Time to resolve by severity** — a table of Resolved / Mean / Longest per
  severity.
- **False-positive rate by rule** — Reviewed, False positive, Benign, and FP
  rate, from analyst verdicts.
- **Open-alert aging** — buckets of how long open alerts have waited, plus the
  oldest open alert.

**Triage metrics**

Per severity (for alerts created in the selected window): Alerts, Open, MTTA
(mean / median / p90), MTTR (mean / median / p90), SLA target
(acknowledge / resolve), and Ack / Resolve breach counts.

- **MTTA** = created → first acknowledgement (leaving "open").
- **MTTR** = created → resolved.
- The window is controlled by the `/api/metrics/triage?window=` value
  (24h / 7d / 30d / 90d / all).

**Unavailable metrics**

Watchpost deliberately does **not** invent numbers it cannot compute honestly
(for example dwell time on replayed synthetic data). Each missing figure is
listed with a reason.

## Understanding the Results

- **All timestamps are this instance's wall clock**, so replayed event times do
  not distort resolution times.
- On the demo, every alert comes from synthetic scenarios, so the triage
  numbers measure how quickly *someone clicked through demo alerts*, not a
  real team's performance. The metric panel carries the synthetic label:
  `synthetic` is `none`, `some` or `all`, with the alert count.
- An alert that left "open" before acknowledgements were recorded is reported
  as `ack_unknown` and left out of MTTA and ack breaches.
- The **SLA targets** are built-in starting points (critical: acknowledge within
  15 min / resolve within 4 h; high: 1 h / 24 h; medium: 4 h / 3 d;
  low & info: 24 h / 7 d), not a contract. Alerts past a target show an
  **SLA: … overdue** badge on the alert list.

## Troubleshooting

- **"No events yet"** — nothing is stored; load demo data or ingest logs.
- **MTTA shows "—"** — no alert in the window has yet been acknowledged, or all
  ack times are unknown.
