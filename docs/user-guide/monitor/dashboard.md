# Dashboard

**Overview**

The **Dashboard** (`#dashboard`) is the landing view of the console: a dark,
command-centre screen that shows what is happening now. Panels update live
over a server-sent event stream (with an automatic polling fallback).

**Purpose**

Instead of digging into lists, an analyst can watch attacks arrive on a map,
see which rules are firing, and jump straight into an alert or incident. It is
the "what should I look at first" screen.

**How to access**

Click **Dashboard** in the **Monitor** group of the side rail, or open
`#dashboard`. On a phone, use the **Dashboard** tab.

## Interface Overview

If no events are stored, the dashboard shows one card with a single action
(for example **Load demo data** for admins, or a link to Ingest). Once data
exists, the full panel grid appears.

**Toolbar (top of the Dashboard view)**

- The **Open alert queue** link jumps to the alert list.
- A **Saved dashboard view** dropdown (see below), plus **Apply**.
- Analyst/admin: a **Save a view** control.

**Status strip (always visible, above everything)**

Live tiles for **Events / min**, **Open alerts**, **Critical**, **Incidents**,
**Stored** events, **Health** checks, **LIVE/OFFLINE** stream state and a UTC
clock. A **banner** appears only when system health is not okay and links to
the Health view.

**Menu counts**

**Incidents** and **Alerts** in the left menu show what is not resolved: red for
critical and high, yellow for medium, soft blue for low and info. A colour with
nothing open has no badge.

**Panels**

| Panel | What it shows |
| --- | --- |
| **Investigation map** | Fictional cities and internal sites with route arcs to HQ. Synthetic geo only. Select a city for its linked incident; **Next incident** steps through the graph. **Map details** toggles 2D / 3D and lists the busiest arcs. |
| **Live event stream** | Recent events as they arrive, with **Pause**. |
| **Alerts over time** | Stacked severity chart plus event volume. |
| **Top attacker IPs** | By evidence events (a public address is the real address). |
| **MITRE ATT&CK coverage** | The technique matrix, graded by evidence level, with an **Export Navigator layer** link. |
| **Incident board** | Open / Investigating / Resolved columns with **all incidents →**. |
| **Top rules** | Rules by alert count (all time). |
| **Health** | Each health check, stream mode and recent detection runs. **details →** goes to the Health view. |
| **Riskiest entities** | Alert weight per entity, decayed by age. |

## How to Use

1. Click **Dashboard**.
2. If the store is empty, press the one action button on the empty card
   (for example **Load demo data** as an admin).
3. Read the panels. Click an incident card to open it, an entity to reach the
   entity page, or a technique to inspect coverage.
4. To stop the live event drip while you read, press **Pause**.

### Saved dashboard views

Analysts and admins can save arrangements of the dashboard so the same
severity filter and panel layout can be re-applied.

1. Open **Save a view** on the toolbar.
2. Fill in:
   - **Name** (required).
   - **Severity** — All severities / Critical + high / Critical only.
   - **Panels** — Full dashboard / Triage focus / Telemetry focus.
   - **Visibility** — Private or Shared.
3. Press **Save new**.

To switch between saved views, choose one in the dropdown and press **Apply**.
You can **Delete mine** for a view you own. Viewers can apply saved views but
cannot save them.

> A saved layout that hides the coverage matrix shows a small **coverage chip**
> that links to the Coverage tab of Detection rules so the ATT&CK grading stays reachable.

## Understanding the Results

- **The map positions are synthetic.** `watchpost/geo.py` maps only the RFC
  5737 documentation ranges (e.g. `203.0.113.0/24`) to fictional city names,
  and private ranges to internal sites. It is a fixed demo table, never a
  real geo lookup. Unknown addresses are never placed.
- **The ATT&CK matrix** is graded: **Validated** (an enabled rule caught a
  labeled attack), **Mapped only**, **Disabled**, or **Gap**. Only Validated
  counts as covered.
- The **Live event stream** reflects normalized events, not raw log lines.

## Practical Examples

- An admin loads demo data and watches the incident board fill; they then
  click an incident to start a case.
- An analyst saves a **Triage focus** view filtered to **Critical + high** so
  the board, timeline and feed are always visible on their shift.

## Related Features

- [Incidents](../investigate/incidents.md)
- [Coverage](../detection/coverage.md)
- [Metrics](metrics.md)
- [Attack storyline](../operations/attack-storyline.md)

## Troubleshooting

- **Dashboard shows the empty card** — no events are stored. Load demo data
  (admin) or ingest logs (see [Ingest](../operations/ingest.md)).
- **The map stays dark** — until the globe is ready the map panel is dark;
  without WebGL, or if it stops loading, a flat map is shown instead.
- **The LIVE badge is absent** — the event stream could not connect; the page
  polls instead and the badge is not LIVE. This is usually a proxy/timing
  matter, not a data problem.
