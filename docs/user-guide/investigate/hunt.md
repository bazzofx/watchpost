# Hunt

**Overview**

**Hunt** is a free-text query box over your stored events. It uses a compact
query language to find events, and can aggregate them with `stats`, `top` or a
time chart. Each hunt lives in the URL (`#hunt/<query>`), so a hunt is a link
you can share.

**Purpose**

Detection rules are reactive. Hunt is proactive and investigative: ask ad-hoc
questions like "which accounts failed to log in as `admin` this week?" or
"what outbound traffic crossed the firewall today?" — and save the good queries
to re-run later.

**How to access**

Click **Hunt** in the **Investigate** group, or open `#hunt/<query>`.

## The query language

Terms are combined with **AND** (there is no OR). When you run a hunt, the
server parses each term and the page shows **Parsed as** chips so you can
confirm it read what you meant.

| Form | Example | Meaning |
| --- | --- | --- |
| `field:value` | `user:alice` | Exact match. Usernames, host, source and outcome ignore case. |
| `field:prefix*` | `host:web*` | Starts with (unquoted values only). |
| `field:"quoted"` | `user:"svc backup"` | Literal value; spaces and `*` are not special. |
| `word` or `"phrase"` | `"invalid password"` | Message contains. |
| `NOT term` or `-term` | `NOT src_ip:10.0.0.5` | Excludes (events with no value in that field are kept). |
| `last:` | `last:24h` | Time window up to now (at most 365 days). Units: `m`, `h`, `d`. |
| `since:` / `until:` | `since:2026-10-01` | ISO times, UTC unless given an offset. |
| `bytes:` | `bytes:>=1000000` | Byte count comparison (`>=`, `>`, `<=`, `<`, `=`). |

**Fields:** `user`, `host`, `source`, `outcome`, `src_ip`, `dest_ip`, `ip`
(source or destination), `batch_id`, `event_type`, `severity`, `dest_port`,
`synthetic` (0/1/true/false), `threat` (threat-intel feeds), `message`.

Queries are capped at **500 characters and 20 terms**. Results page 100 per
page and sort newest first.

### An aggregation stage (`|`)

One stage may follow the filter after a `|` (a `|` inside a quoted value is
part of the value).

| Stage | Example | Result |
| --- | --- | --- |
| `stats` | `event_type:auth_failure \| stats count, dc(user) by src_ip` | Grouped counts, largest first. Aggregates: `count`, `dc(<field>)`, at most 3, with optional `by`. |
| `top [N]` | `event_type:auth_failure \| top 10 src_ip` | Top N values (1–100, default 10) with count and percent of matched events. |
| `timechart` | `host:web* last:24h \| timechart span=1h by user` | Events per time bucket (`span=` 5m/15m/1h/6h/1d); with `by`, the 5 largest series are kept and the rest summed into `other`. |

- Only one stage per query.
- Click a value in a `stats`/`top` result to add `field:value` to the filter
  and show the matching events.
- `timechart` renders as an inline chart with a **Data table** below it.

## How to Use

1. Open **Hunt**.
2. Type a query, for example the bundled **Brute force** example:

   ```
   event_type:auth_failure user:admin src_ip:203.0.113.45 synthetic:1 last:7d
   ```

   Or click one of the **Example hunts** (Brute force, Impossible travel, Large
   transfer) to load it.

3. Press **Hunt**. The **Parsed as** chips confirm how each term was read.
4. Read the results table; click a row (or **View details**) for the full event.
5. To aggregate, append a `|` stage.

### Keyboard

- `/` focuses the Hunt query box from any view.
- `?` shows the shortcut help.

## Saved searches

**Save a search** (analyst/admin) re-runs a query with one click:

1. Run the hunt you want to save.
2. Press **Save search**.
3. Give it a **Name**, a **Query** (checked on save) and an optional
   **Description**, then **Save**.

The **Saved searches** card lists existing searches with owner and creation
time. To run one, click its name. Analysts/admins can **Delete** their own;
admins can delete any. **Promote to detection…** turns a saved search into a
detection rule (see
[Importing detections](../detection/importing-detections.md)).

## Understanding the Results

- **The server echoes how each term was parsed** — the browser does not
  interpret the language itself.
- **User grouping folds ASCII case** (`Alice` and `alice` are one group in
  `stats`/`top`/`timechart`); other fields group exactly.
- Aggregations count in SQL (with a `LIMIT`), so a large table is never loaded
  into memory in full.
- `stats` caps at 1000 groups and `top` at N; when results are truncated the
  page says so.

## Related Features

- [Events](events.md) — the same normalized store, browser-style.
- [Entities](entities.md) — every entity page has a **Hunt** link prefilled.
- [Importing detections](../detection/importing-detections.md) — promote a saved search to a rule.
- [Threat intelligence](../administration/admin-console.md) — hunt `threat:*` to see tagged events.

## Troubleshooting

- **"Parsed as" disagrees with my intent** — quotes and case matter; check the
  chips.
- **A `timechart` says it will draw more buckets than allowed** — narrow the
  time range or use a wider span (at most 500 buckets).
- **Query too long / too many terms** — keep it under 500 characters and 20
  terms.
