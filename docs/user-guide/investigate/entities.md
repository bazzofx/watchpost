# Entities

**Overview**

An **entity** is one **account** (`user`), **source IP** (`src_ip`) or **host**
that appears in your events. Each entity page shows a **risk score** — a
published, arithmetic measure of how much harmful activity that entity is
involved in — plus the alerts that contribute to it, its incidents and its
recent events.

**Purpose**

Risk scoring answers "how suspicious is this account / address / host?" with a
number you can verify by hand. It is transparent and deterministic: every point
traces to an alert; there is no machine learning.

**How to access**

Click any user, source IP or host link elsewhere in the console (in evidence
tables, incident details, alerts), or open `#entity/<kind>/<value>`.

## The risk formula

Each alert whose evidence includes the entity adds its **severity weight**:

| Severity | Weight |
| --- | --- |
| critical | 40 |
| high | 20 |
| medium | 10 |
| low | 5 |
| info | 1 |

Each weight is **halved every 24 hours** of age. Age is measured from the
**newest event in the database** (not the wall clock), so replayed demo data
does not decay to zero. Alerts closed as **false positive or benign add
nothing**.

If an alert's severity was raised because the entity was on a high/critical or
sensitive-data **asset**, the breakdown shows the rule's base severity and the
asset note.

## Interface Overview

- **Header** — the kind (Account / Source IP / Host), the value, and a
  **Hunt this <kind> (last 7 days)** link that opens Hunt prefilled.
- **KPIs** — Risk score, Alerts counted, Incidents, Events, First seen, Last
  seen.
- **Alerts by day** — a per-day bar chart of the entity's stored events.
- **Why this score** — the table of contributing alerts with their severity,
  status, base weight, age, decay and weight. The weights here **sum to the
  score**.
- **Incidents** — the incidents the entity appears in.
- **Recent events** — the entity's latest stored events.

## How to Use

1. From an evidence table, click a user, source IP or host. The page opens with
   the risk score at the top.
2. Open **Why this score** to see each contributing alert and its weight.
3. Click any contributing alert to open it.
4. Press **Hunt this … (last 7 days)** to pull every matching event from Hunt.

## Understanding the Results

- **The score is the sum of the weights in the table** — nothing hidden.
- An asset weighting can make an alert appear with a higher severity than the
  rule's base; the table says so.
- If `viewer_masking` is on, the entity id and page are shown to a viewer under
  a pseudonym, and a pivot on that pseudonym still resolves on the server.

## Related Features

- [Alerts](alerts.md)
- [Incidents](incidents.md)
- [Hunt](hunt.md)
- [Admin console: Asset inventory](../administration/admin-console.md)

## Troubleshooting

- **Why is the score low for a host with many events?** — only alerts with the
  entity in their evidence count, and false-positive/benign alerts add nothing.
