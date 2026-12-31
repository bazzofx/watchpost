# Database optimization — work done and remaining

Scope note: this file tracks the database-optimisation work for Watchpost (SQLite-backed
single-file store). It records what has been implemented and measured, what remains, and the
expected impact of each remaining item. All numbers are from the same host used throughout
(Python 3.12.6 / SQLite 3.45.3 / Windows 10, 12 CPUs) unless stated otherwise.

---

## 1. Completed work

### P1.4 — TTL cache on `metrics()` / `dashboard()`  ✅
- New module `watchpost/aggcache.py`: a process-wide, thread-safe TTL cache (5 s).
- `watchpost/server.py`: the `/api/metrics` and `/api/dashboard` handlers serve from the cache.
  Masking still applies correctly because it runs at the HTTP response layer after the handler
  returns the raw aggregate.
- `watchpost/engine.py`: `store_batch()` calls `aggcache.clear_all()` after commits so fresh
  events are never hidden behind a stale board. A short TTL bounds any residual staleness.
- Test: `tests/test_agg_cache.py` (7 tests pass).

**Measured benefit (@200k rows):**
| Handler | cold (uncached) | cached | speedup |
|---|---|---|---|
| metrics | ~410 ms | ~3.3 ms | **~125×** |
| dashboard | ~183 ms | ~3.3 ms | **~55×** |

### P2.6 — Drop redundant event indexes  ✅
- `watchpost/db.py`: removed three event indexes that the `EXPLAIN QUERY PLAN` audit proved are
  never the chosen seek index:
  - `idx_events_user(user, ts)` — all user equality uses `COLLATE NOCASE` → covered by `idx_events_user_nocase`
  - `idx_events_host(host, ts)` — all host equality uses `COLLATE NOCASE` → covered by `idx_events_host_nocase`
  - (`idx_events_batch_nocase` was also dropped here, then restored: the Events filter and Hunt compare
    `batch_id` with `COLLATE NOCASE` and scanned every event without it.)
- Added idempotent `DROP INDEX IF EXISTS` in `init_schema` so existing databases migrate in place.
- Kept `SCHEMA_VERSION = 15` (multiple tests pin it); index pruning is a startup-maintenance action.
- Events table now has **17 indexes** (was 20).

**Measured benefit (bulk insert @200k rows, batch 5000):**
| Config | rows/s | |
|---|---|---|
| old (20 idx) | ~9,300 | baseline |
| new (17 idx) | ~27,300 | **~2.9× faster inserts** |

### P1.1 — Tiered retention (wiring/config)  ✅
- No code change required: `retention.py` engine + `launcher.start_if_enabled(app)` already existed.
- Documented in `deploy/watchpost.env.example`. Engage by setting `SIEM_RETENTION_HOT_DAYS`
  (recommended ~3) plus optional `_WARM_DAYS` / `_TOTAL_DAYS`. Off by default (lab keeps everything).

---

## 2. Remaining work

### P1.3 — Last-pass: avoid the O(N) `COUNT(*)` per event/hunt page  ⏳ high value, API/UI risk
- **Where:** `watchpost/queries.py` `page_events()` runs `SELECT COUNT(*) FROM events {where}`
  on every page/lookup to report `total`.
- **Why careful:** `total` is part of the documented API, is used by the front-end
  (`static/app.js` renders “X of Y events” and disables the “Older” button), and ~30 tests assert it.
  It cannot be dropped bluntly.
- **Expected improvement:** removes an O(N) index scan per event/hunt request. At ~1M rows that
  scan was measured at tens of ms; with paging + concurrent analysts this is a meaningful constant
  read tax even though the dashboard/metrics are now cached.
- **Options (from safest to most invasive):** (a) cache the count per (where,args) with a short TTL,
  (b) skip the count on the `since_id` streaming path where the global total is not meaningful,
  (c) serve no-filter totals from a maintained counter/`MAX(id)` while keeping exact counts for
  filtered queries.
- **Effort:** ~0.5–1 day. Risk: medium (must preserve `total` semantics + ~30 tests).

### P2.7 — PRAGMA / WAL checkpoint tuning  ⏳ low risk, moderate value
- Set `wal_autocheckpoint` / run a periodic `wal_checkpoint(TRUNCATE)` so the WAL does not grow
  unbounded (a 1M-row build earlier produced a >5 GB transient WAL). Consider a modest
  `synchronous=NORMAL` only if the durability tradeoff is acceptable for telemetry.
- **Expected improvement:** smaller on-disk WAL, lower commit cost, faster clean shutdowns.
  On already-batched writes expect a **modest ~5–20%** write gain; the main benefit is preventing
  WAL blow-up and the associated checkpoint stalls at higher volume.
- **Effort:** ~0.5 day. Low risk.

### P2.8 — Connection pooling  ⏳ medium value, higher risk
- Today every HTTP request opens/closes its own SQLite connection. Pooling a few read connections
  would share the page cache and amortise setup.
- **Expected improvement:** reduces per-request fixed overhead; helps concurrent read-heavy loads.
  Not a headline write-path change. Touches the connection model (medium risk), so do it carefully
  and keep writes serialized (single writer / `busy_timeout`).
- **Effort:** ~1–2 days. Medium risk.

### P2.9 — Rate-shape burst ingestion (queue/batching)  ⏳ the real write-side ceiling-raiser
- Buffer/batch device ingestion (larger batches, async acknowledgement) so many simultaneous
  devices do not each hit the single-writer lock. Measured: 4 concurrent ingest threads raised
  per-request latency ~5–7× (P50 4.4 s) vs single-threaded. A queue in front converts
  “many small sync writes” (≈450/s) into few large batches (≈19.5k/s).
- **Expected improvement:** the single biggest lever on ingest latency under concurrency and on
  raising the sustained device capacity; pairs with P2.6 (already done).
- **Effort:** ~2–4 days. Medium risk (changes the ingest API/acknowledgement contract).

### P3 — Short-term index/read tuning  ⏳ mixed
- Mostly covered by P2.6 (index consolidation already applied). Two smaller follow-ups:
  - **FTS5 message index** for `message`/hunt text (removes ~480 ms @1M text scans) — high value but
    the most invasive remaining read feature (~4–7 days; background indexer + re-point call sites).
  - **Timestamp storage**: keep ISO text (lexicographic) or add an integer epoch column to shrink the
    index/table and speed range scans — medium effort, touches normalization/schema.

---

## 3. Recommendation

For the current position (read side already cached; inserts ~2.9× faster with 17 indexes), the
**highest value-to-risk/effort next step is P2.7 (WAL/checkpoint tuning)** — it is cheap, low risk,
directly supports the write-side goal, and prevents the WAL blow-up seen at scale.

If the priority is **read interactivity at larger tables**, do **P1.3** next (count caching), done
carefully to preserve the API/UI/tests.

If the priority is **sustained ingest capacity / burst handling**, do **P2.9** (rate-shaping/queue) —
it is the largest remaining write-side lever.

---

## 4. Retention is now configurable from the UI (replaces the hardcoded "off" default)

The user-facing "Retention is off" error no longer requires editing `SIEM_RETENTION_HOT_DAYS` in the
environment. Retention settings are runtime-editable.

### What changed
- **Default is now ON with a tolerable window** (`hot=3d`, warm/total never). The database no longer
  grows without bound out of the box; the old "keep everything forever" behaviour is opt-in by setting
  hot = 0 in the UI.
- **Runtime settings:** `watchpost/retention.py` persists `retention_hot_days/warm/total` in the
  `settings` table (`load_settings` / `save_settings` / `seed_settings`), and `reload_policy(config,
  conn)` rebuilds the live `retention.current_policy` that the `Service` thread and `/api/retention`
  routes read.
- **API:** `POST /api/retention/settings` (admin) validates and applies changes immediately without a
  restart; `GET /api/retention` now returns `settings` and `capacity` alongside the policy.
- **Service:** reads the live `current_policy` each run (or a fixed policy if supplied), so a UI edit
  takes effect on the next scheduled run.
- **Front end** (`static/app.js`): the Admin retention card now has an editable form (hot/warm/total
  days) and a **Suggested limits** table for 5/10/50/100 devices at 5,000 logs/hr each, with a
  `Reads OK` / `Ingest OK` judgement and a rated per-device capacity.

### Capacity guidance
The table is derived from the measured single-process figures on the reference host (see §
Verification). Ingest ceiling ~347 logs/s normal path (higher batched), reads cached. At 5,000
logs/hr/device all four device counts (5/10/50/100) are within the sustained ceiling; the UI flags
any row that would exceed it.

### Tests
- `tests/test_retention.py`: new `SettingsTests` cover the on-by-default policy, config-first seeding,
  save/load round-trip + validation, and the capacity table shape. `ServiceTests` updated for the
  optional explicit policy.
- The two pre-existing Windows-only failures (path-separator assert and temp-file teardown lock) are
  unrelated to this change.

---

## 5. Verification / how these were measured

- Read paths: handler + JSON, warm, via the `scripts/loadtest.py` and `bench-scratch/*.py` harnesses.
- Index usage: `EXPLAIN QUERY PLAN` over every distinct events-table query the app issues.
- Index drop migration tested on both fresh and upgrade (pre-existing) databases.
- Note: the wider test suite shows some pre-existing Windows-only failures (temp-file lock during
  teardown, path-separator assertions) unrelated to these changes; the targeted logic tests pass.
