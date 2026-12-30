# Health

**Overview**

The **Health** view reports the health of Watchpost itself — the storage,
ingestion and detection pipeline, and its dependencies — plus the health of the
**log sources** that feed it.

**Purpose**

A SIEM that breaks silently is worse than one that breaks loudly. Health tells
you what, if anything, is wrong with the pipeline and what to do about it, and
flags log sources that have gone quiet (a sign a forwarder stopped or an
attacker interfered with logging).

**How to access**

Click **Health** in the **Operations** group, or open `#health`. A **banner**
also links here whenever overall health is not okay.

## Interface Overview

### System health

Buttons: **Re-check** (all roles) refreshes the report; **Run detection (full
scan)** (analyst/admin) runs detection over unprocessed batches to recover from
a failed run.

- **Overall** — the worst of the component checks.
- Per check, a status badge, latency, a message, **What to do** guidance when
  unhappy, and an expandable **details** view.

The checks that are always present:

| Check | Failing / degraded when |
| --- | --- |
| **storage** | The event store cannot be read or written (failing); less than 100 MB free (degraded). |
| **ingestion** | Server-side ingestion errors in the last 24 h, or > 25% of records rejected (degraded). |
| **detection** | The last detection run failed (failing); rules off, a run stuck, or batches skipped (degraded). |
| **dependencies** | Python < 3.10, SQLite < 3.35, or the DB directory not writable (failing); console files missing (degraded). |

**syslog** only appears when the syslog listener is on, and **storyline** when a
storyline is running.

### Log source health

Groups events by (source, host) and judges them on **arrival time**, not the
timestamp inside the event. (Source, host) pairs are grouped into pills by
status: **silent**, **late**, **healthy**, **learning**.

| Term | Meaning |
| --- | --- |
| **learning** | Not enough arrivals to know the cadence yet. Never alerts. |
| **healthy** | Not late or silent. |
| **late** | Quiet longer than ~3× the learned cadence (and > 15 min). |
| **silent** | Quiet longer than ~6× the cadence (and > 1 h). A silent source raises a `log_source_silent` alert. |

- On a late or silent row, **Hunt its events** opens a 7-day hunt for that
  source and host.
- **Maintenance windows** (admin proposes, second admin approves on the Rules
  page) excuse planned silence. An admin can **End now** a window early.
- Silence is not trusted blindly: a source going quiet can be an outage, a
  blocked forwarder, or an idle host — it is a reason to look, not proof of
  tampering.

### Recent errors and detection runs

- **Recent errors (redacted)** — the newest errors with component, message and
  guidance.
- **Recent detection runs** — each run's trigger, status, events scanned,
  alerts created / updated / suppressed.

## Understanding the Results

- `GET /api/health` is unauthenticated and returns statuses only (HTTP 503 when
  anything is failing); this page is the authenticated detail.
- If detection fails, events stay stored, the ingest response and UI banner say
  so, and **Run detection** processes the backlog.

## Related Features

- [Endpoints](endpoints.md) — the logs per host + learning stage.
- [Ingest](ingest.md) — the Recent batches audit.
- [Monitor: Dashboard](../monitor/dashboard.md) — the health panel.

## Troubleshooting

- **A source shows "silent"** — check the forwarder/agent and whether a
  maintenance window applies; use **Hunt its events** for context.
- **Detection shows `failed`** — press **Run detection (full scan)** to process
  the backlog; the batch is then marked recovered.
