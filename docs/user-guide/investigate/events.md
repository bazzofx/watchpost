# Events

**Overview**

The **Events** view (`#events`) is a searchable, filterable table of every
normalized event in the store — the same events that drive detection, hunting
and the dashboard. It is how you browse "everything we recorded".

**Purpose**

Events are the ground truth behind alerts. Events search lets you find a
specific event (or set of events) by source, account, IP, type, severity or
message text, and inspect its full original record with secrets redacted.

**How to access**

Click **Events** in the **Investigate** group of the side rail, or open
`#events`.

## Interface Overview

**Filters (a single card):**

| Filter | Behaviour |
| --- | --- |
| **From / To (UTC)** | ISO timestamps; narrowed time range. |
| **Source** | A log-source label, e.g. `demo:*`. |
| **User** | An account name. |
| **IP (src or dest)** | Matches source or destination IP. |
| **Event type** | Any / auth_failure / auth_success / account_lockout / user_created / privilege_use / process_start / network_connection / file_access / syslog / other. |
| **Min severity** | Any / low / medium / high / critical. |
| **Message contains** | Substring of the message text. |
| **Data** | All / Real only / Synthetic only. |
| **Search / Clear** | Run the search, or reset the form. |

**Results table:** Time, Severity, Type, User, Source IP, Host, Source, Message,
and **View details**. The table pages 100 events at a time with **Newer** /
**Older** buttons and a count line (for example "1–100 of 5,231 events").

**Event detail dialog** (click a row or **View details**):

- Normalized fields: ts, ingested_at, source, host, event_type, outcome,
  severity, user, src_ip, dest_ip, batch_id, and whether the event is
  **synthetic**.
- **Host telemetry** fields appear when the event has them (operation, category,
  audit key, command line, file path, pid, exit code and more).
- **Linked alerts** — the alerts this event belongs to.
- **Original record (secrets redacted)** — the raw input with secrets removed.
- **Hunt** links beside user / src_ip / dest_ip / host / event_type open a Hunt
  query for that value (last 7 days).

## How to Use

1. Open **Events**.
2. Use the filters to narrow the store — for example set **Data** to
   **Synthetic only** and press **Search** to see demo events, or enter a host
   to see everything a machine recorded.
3. Click a row for the full event detail.
4. From the detail, use **Hunt** or the linked alerts to pivot into context.

## Understanding the Results

- **Synthetic is a normal field you can filter** (`synthetic=0` real, `1`
  synthetic), not a watermark. Demo events carry `source:demo:<scenario>`.
- The **message** is the normalized event, not the raw line; the raw line is
  available, redacted, in the detail dialog.
- Timestamps without a time zone are treated as UTC.

## Related Features

- [Hunt](hunt.md) — a more powerful query language over the same store.
- [Alerts](alerts.md) — events that drove a rule.
- [Ingest](../operations/ingest.md) — how events get in.

## Troubleshooting

- **"No events match this search"** — the filters are too narrow; widen the
  range or clear the form.
- **Event detail has no Host telemetry** — that field only appears for auditd
  host-telemetry events.
