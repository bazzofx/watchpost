# Ingest

**Overview**

**Ingest** is where you get data into Watchpost from the console: upload a log
file, replay a synthetic attack simulation, see the Ingest API, and review the
recent ingestion batches.

**Purpose**

Detection only runs on events you have stored. Ingest is the manual,
in-the-console way to add data (the other way is the API and collectors covered
in the technical [Live ingestion](../../LIVE_INGEST.md) doc). It also shows you
the health of everything you have sent.

**How to access**

Click **Ingest** in the **Operations** group.

## Interface Overview

### Upload a log file

| Field | Detail |
| --- | --- |
| **File** | `.log`, `.txt`, `.json`, `.jsonl` or `.csv`, up to **5 MB**. |
| **Format** | `auto` (default), `authlog`, `json`, `jsonl`, or `csv`. |
| **Source name** | A label for these events (default `upload`). |
| **Year (BSD syslog)** | A year to apply to BSD syslog lines that carry none (blank = auto / current year). |
| **Mark as synthetic** | Tick to flag the batch as synthetic. |
| **Ingest** | Uploads the file (analyst/admin). |

Sample files for testing are in the `samples/` directory.

### Replay an attack simulation

Select a **Scenario** from the list (each shown as `name — malicious` or
`name — benign`, with the rules it is expected to fire, or "no alerts"), then
press **Replay**. This writes the scenario's events into this instance using
RFC 5737 test addresses. Useful for testing rules against the labeled scenarios
and for comparison with the noise lab.

### Ingest API

A short reference puts a `curl` example on the page for programmatic
ingestion, using a token created under **Admin → API tokens**. (The example
points at the local API — do not post it at a public host.)

### Recent batches

A table of every ingestion: **Received**, **Source**, **Format**,
**Accepted**, **Rejected**, **Detection** (ok / recovered / failed),
**By**, and **Rejection reasons**. Each upload or replay shows a live summary
(`Accepted X, rejected Y. Detection: ok — … Alerts created N, updated M`).

## Understanding the Results

- A **rejection reason** names the record index and why it failed, so you can
  fix the input.
- The **Detection** column shows whether the batch's detection run succeeded and
  how many alerts were created/updated. If detection fails, the events stay
  stored and the UI shows a banner; a full **Run detection** (Health) processes
  the backlog.
- Synthetic events (`mark as synthetic`, or from the simulation replays) carry
  `synthetic=1` and source `demo:*`, and can be filtered out in Events.

## Related Features

- [Events](../investigate/events.md) — see what you ingested.
- [Health](health.md) — **Run detection** to process a backlog.
- [Endpoints](endpoints.md) — machines that send logs on their own.
- [API tokens](../administration/api-tokens.md) — tokens for programmatic ingestion.

## Troubleshooting

- **"File too large"** — the upload limit is 5 MB; reduce the file or send
  programmatically.
- **Detection shows `failed` for a batch** — the events are stored; rerun
  detection from **Health** and the batch should be marked `recovered`.
