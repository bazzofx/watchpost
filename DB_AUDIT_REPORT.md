# Watchpost — Database Performance Audit, Scalability Assessment & Optimisation

**Date:** 2026-12-29
**Environment:** Python 3.12.6, SQLite 3.45.3, Windows 10 (12 CPUs / AMD64), `watchpost` repository.
**Method:** Static source review of the DB layer plus measured benchmarks on this host. All numbers below are from this one machine (not a hardware-independent benchmark).

---

## 1. Executive summary

Watchpost stores all of its data in a **single SQLite database file**. The current design comfortably meets the *sustained average* target workload, but its **read side does not scale**: the SOC dashboard and metrics queries run full-table scans that degrade to **multi-second latencies once the events table reaches ≈1M rows**, which the target workload (100k logs/hour) reaches after only **10 hours** of continuous ingestion. Unless retention pruning is enabled, read latency becomes a day-one problem at the target volume.

Key numbers at a glance (this host):

| Concern | Finding |
|---|---|
| Full-path sustained ingest | **347 events/s** (≈13× the 27.8/s target) |
| Raw DB bulk insert | ~15,400–19,500 rows/s (single writer, batched) |
| Concurrency limit | SQLite single-writer → multi-device bursts only ~1.4–2k/s, write latency 5–7× worse |
| Sustained soak | Stable, 0 lock errors at ~500/s |
| **Read scaling (metrics handler)** | **203 ms @ 100k → 847 ms @ 400k → 2,122 ms @ 1M rows** |
| **Read scaling (dashboard)** | **99 ms @ 100k → 384 ms @ 400k → 1,124 ms @ 1M rows** |

**Bottom line:** the database can *absorb* the target telemetry rate, but the **analyst-facing reads** (dashboard, metrics, text/hunt search) are the real scalability ceiling and must be addressed (retention pruning + index/FTS + caching) to run the target volume for more than a day.

---

## 2. Current architecture (review findings)

### 2.1 Engine, version, configuration
- **Engine:** SQLite, single file. Default path `data/watchpost.db` (config `SIEM_DB`, `watchpost/config.py`).
- **Version:** schema version **15** (`watchpost/db.py` `SCHEMA_VERSION`); migrations applied at startup via `ALTER TABLE`.
- **Per-connection config** (`db.connect`, `db.py`):
  - `journal_mode=WAL` for on-disk DBs (better read/write concurrency).
  - `foreign_keys=ON`
  - `busy_timeout=10000` (10 s)
  - `isolation_level=None` (SQLite autocommit mode; transactions are explicit).
  - `row_factory=sqlite3.Row`.
- Both on-disk and `:memory:` databases are supported (demo uses in-memory).

### 2.2 Connection management — **no pooling**
Every HTTP request opens its own connection and closes it in a `finally` (`server.py` `App.conn()` → `connect(...)`; `Handler._handle` `self.conn = self.app.conn()` ... `self.conn.close()`). Under `ThreadingHTTPServer` each request runs on its own thread with a fresh connection.

**Implication:** connection setup overhead (PRAGMA/WAL setup, pager warm-up) is paid per request; there is no reuse. For read-heavy dashboards this adds constant overhead, and it means SQLite's page cache is not shared across requests. This is fine for a single-process local lab but is a throughput and latency tax under load.

### 2.3 Schema, relationships, data types
- `events` (append-only log of normalized fields: `ts` TEXT, `ingested_at`, `source`, `host`, `event_type`, `outcome`, `severity`, `user`, `src_ip`, `dest_ip`, `message`, `raw`, `batch_id`, `synthetic`, `threat`).
- `ingest_batches` (one row per accepted batch; counts, first-100 rejections, detection status).
- Detection/alerting: `rules`, `rule_history`, `alerts`, `alert_events` (join), `alert_notes`, `alert_activity`, `detection_runs`.
- Correlation/incidents: `incidents`, `incident_alerts`.
- Tuning: `suppressions`, `rule_suppression_windows`, `maintenance_windows`, `change_requests`, `evaluation_runs`.
- Inventory/hunt: `assets`, `saved_searches`, `dashboard_views`.
- Identity/auth: `users`, `sessions`, `mfa_pending`, `api_tokens`, `settings`.
- Ops: `audit_log` (hash-chained), `error_log`, `health_probe`, `meta`, `archives` (retention).
- Times are stored as **ISO-8601 TEXT** ("YYYY-MM-DDTHH:MM:SS.mmmZ") so lexicographic order == chronological order. This is convenient but TEXT timestamps are larger and slower than integer epochs for range scans & comparisons.

### 2.4 Indexes and write amplification — **a key cost**
The `events` table carries **17 indexes** (verified against the built DB):

```
idx_events_ts, idx_events_src_ip(src_ip,ts), idx_events_user(user,ts),
idx_events_type(event_type,ts), idx_events_batch(batch_id),
idx_events_user_nocase(user COLLATE NOCASE, ts), idx_events_host(host, ts),
idx_events_host_nocase(host COLLATE NOCASE, ts), idx_events_dest_ip(dest_ip, ts),
idx_events_severity(severity, ts), idx_events_ingested(ingested_at),
idx_events_synthetic(synthetic), idx_events_source_host(source, host, ingested_at),
idx_events_source_nocase(source COLLATE NOCASE, ts),
idx_events_outcome_nocase(outcome COLLATE NOCASE, ts),
idx_events_batch_nocase(batch_id COLLATE NOCASE, ts),
idx_events_threat(threat) WHERE threat IS NOT NULL
```

Every single insert must maintain the table row **plus up to 17 B-tree indexes**. On-disk footprint measured at **≈1.25 KB per event row** (124.5 MB for 100k rows). This write amplification is the main reason raw single-row autocommit inserts are slow (~450/s) while batched inserts amortise it (~19k/s). Some redundancy is unavoidable; the NOCASE variants cannot serve all queries, but several duplicate the plain/ts form.

### 2.5 Ingestion & processing
Five ingest paths funnel into `engine.store_batch` / `engine.ingest` (`engine.py`):
1. `POST /api/ingest` (JSON; single event, array, or `{source, synthetic, events}`).
2. `POST /api/ingest/upload` (file upload; `format`, `year`).
3. `scripts/shipper.py` (tails files, POSTs complete lines).
4. Optional syslog listener (RFC 3164/5424), flushes through `engine.ingest` about **every 2 s**; queue holds 50,000 frames (drops beyond).
5. Demo/storyline (in-process, synthetic).

`store_batch`:
- tags threat intel, then in **one `BEGIN IMMEDIATE` transaction**:
  - `executemany INSERT` into `events`,
  - one `INSERT` into `ingest_batches`.
- Batch limit `SIEM_MAX_BATCH_EVENTS` (default 20,000); upload cap default 5 MiB.

**Detection** runs on every ingest call over the batch's time window (widened by the longest rule window), serialized by a **process-wide `_detection_lock`** so two ingests never double-create an alert. **This lock is a serialization point in the real path.**

### 2.6 Read/write operations & transactions
- Writes: explicit `transaction()` context (outer `BEGIN IMMEDIATE`, nested via savepoints).
- Reads open a fresh connection, run queries directly (autocommit), close it.
- Audit log writes need the write lock (`BEGIN IMMEDIATE`) — an extra serialization point on state-changing operations.

### 2.7 Data retention & growth
- **Retention is off by default.** `watchpost/retention.py` policies (hot → warm → cold → deleted) only engage when `SIEM_RETENTION_HOT_DAYS` is set. So by default **every event lives in the table forever**.
- Even with retention on, events referenced by an open alert/learning finding are **kept as evidence** (`kept_as_evidence`), so alert-linked rows accumulate.
- `DELETE_CHUNK=5000` bounds deletion transaction size, but nothing mitigates the growth up to that point.

**Growth math (target workload):** 100k events/hour → **2.4M rows/day → ~3 GB/day** at 1.25 KB/row. At the **100 k/hr target the table reaches the ≈1M-row "reads degrade" point in 10 hours**.

### 2.8 Caching — **none on the hot read paths**
Only small, specialised caches exist: masking pseudonyms, geo country lookups, public pulse, live-feed traffic, threat-intel matchers, static asset bytes. **The dashboard, metrics, events, and hunt queries hit SQLite every time** with no application-level memoization or periodic refreshes.

### 2.9 Inefficient/redundant operations found
1. **`page_events` runs a full `COUNT(*)` on every page** (`queries.py:236`) to report `total`, even when the caller only wants the first page — this is an O(N) index scan on every event/hunt query.
2. **`metrics`/`dashboard` run multiple full-table `COUNT(*)` + `GROUP BY`** queries every call (`queries.py` `metrics()`, `dashboard()`). Measured query plans show `SCAN ... USING COVERING INDEX` + `USE TEMP B-TREE FOR GROUP BY/ORDER BY` for `events_total`, `top_failure_ips`, `events_by_type`, per-minute histograms, and the alert timeline. These are inherently O(N) and are the single biggest read bottleneck.
3. **Non-indexed free-text search:** `message LIKE '%...%'` and hunt text terms do full-table scans (no FTS5 index). 100k rows → ~50–100 ms; 1M rows → ~480 ms.
4. **17 indexes maintenance** on every insert (write amplification).
5. **`hunt` host-prefix+NOT** measured at **512 ms @ 100k** — a correlated anti-pattern query.
6. **`alert detail`/`entity: user`** build heavy multi-join/evidence queries measured at ~114 ms @ 100k.
7. **No connection pooling** — per-request connection churn.

---

## 3. Workload-simulation results

### 3.1 Target baseline vs measured capacity

| Quantity | Target | Measured (this host) | Verdict |
|---|---|---|---|
| Sustained average rate | 27.8 logs/s | 347 logs/s (full path) | **13× headroom** |
| Raw native bulk insert | — | ~15–19k logs/s | plenty |
| Concurrency (multi-device burst) | bursts | ~1.4–2k logs/s aggregate | marginal |
| Read latency (metrics/dashboard) | interactive | degrades to seconds @1M rows | **fails at scale** |

The **sustained average is easily met**. The failure modes are (a) **bursty concurrent writes** causing latency spikes, and (b) **read-side degradation** as the table grows.

### 3.2 Write performance (P50/P95/P99, inserts/s)

**Raw DB write (microbench, warm):**

| Test | Result |
|---|---|
| Single-row insert (autocommit, 1 row/txn) | 452/s · P50 **1.96 ms** · P95 3.86 · P99 7.95 |
| Bulk insert (1000-row batch, 1 txn) | ~19,500/s · avg 45.5 ms/batch |
| 4 concurrent writers | ~15,434/s, **0 lock errors** |
| Burst 20k, batch=5000 | ~15,229/s |

**Full ingest path (parse+normalize+store+detection), 100k events, loadtest.py:**

| Step | Time | Share |
|---|---|---|
| Ingest (all the above) | 287.8 s = **347 events/s** | 100% |
| of which per-batch detection | 207.7 s | **72%** |
| of which (implied) storage | ~80 s | ~28% |

**Conclusion:** Detection (the Python rule engine) — **not the database writes** — dominates ingest time. DB storage itself is ~10× faster than the measured 347/s full-path rate.

### 3.3 Read performance (handler + JSON, warm)

**Full dataset (100k events, with alerts):**

| Read path | p50 ms | p95 ms |
|---|---|---|
| events: no filter | 7.4 | 9.4 |
| events: user | 9.4 | 11.1 |
| events: message text | **104** | 168 |
| hunt: user + type | **161** | 204 |
| hunt: host prefix + NOT | **512** | 580 |
| alert detail | 7.0 | 8.1 |
| dashboard | **108** | 120 |
| metrics | **267** | 302 |
| entity: user | **114** | 136 |

### 3.4 Scaling the table size (the decisive curve)

Fast-build dataset (no alerts → these only exercise the events-table scans; real datasets with alerts would be strictly worse):

| Read path | 100k | 200k* | 400k | 1M |
|---|---|---|---|---|
| events no-filter | ~11 | 11 | 14 | 28 |
| events text search | ~53 | 192 | 193 | 478 |
| hunt user+type | ~73 | 292 | 304 | 773 |
| dashboard | ~99 | 201 | 384 | **1,124** |
| metrics | ~203 | 497 | 847 | **2,122** |

*200k column is the alerts-enabled `scalereads200k.json` dataset; others are the no-alert fast build.

**Read paths scale near-linearly with table size.** The two SOC-critical handlers — **metrics (2.1 s) and dashboard (1.1 s) at 1M rows** — cross the "interactive" threshold well before that. Because the target workload reaches 1M rows in ~10 hours, **read latency collapses within a single day of production use without mitigation.**

### 3.5 Concurrency / device scaling (100 / 250 / 500 / 1000 devices)

Raw concurrent writers loading their own share (20k rows total, batch=1000):

| Devices (threads) | Aggregate inserts/s | Lock errors |
|---|---|---|
| 1 (control) | ~24k | 0 |
| 100 | 2,033 | 0 |
| 250 | 1,447 | 41 |
| 500 | 1,703 | 16 |
| 1000 | 1,709 | 0 |

**Finding:** SQLite's single-writer model caps multi-device concurrent burst throughput at roughly **1.4–2k events/s** — over **an order of magnitude below** the single-writer bulk rate — and introduces lock waits. This is still above the 27.8/s target for *average*, but a true simultaneous burst from many devices (all 100 devices POSTing at once, and especially at 250–1000 devices) will queue and spike latency.

**Real full-path concurrency (4 threads calling `/api/ingest`, batch=1000, 40k):**
- Aggregate: **904 events/s** (still > target).
- Per-request latency: **P50 4.4 s, P95 6.3 s** vs 0.85 s single-threaded → **write acknowledgement latency ~5–7× worse under concurrency**, from SQLite write serialization + the detection lock.

### 3.6 Sustained & burst workload
**Soak (50k base + 10k target, batch=2000):** per-window ~500–880 events/s, **0 lock errors**, stable across windows (DB grew to 49 MB). No pathological degradation over the interval.
**Burst (20k in one shot, batch=5000):** 15,229 events/s instantaneous; a `COUNT(*)` right after ~0.5 ms.

### 3.7 Practical capacity (this host)
- **Writes:** comfortably support the 27.8/s target (347/s full-path, ~19k/s raw bulk). Concurrent/burst writes are the limiting factor for *write-side* spikes, not average.
- **Reads:** functional up to a few hundred k rows; **≈1M rows is the practical read capacity ceiling** before the dashboard/metrics exceed ~1 s. At the target rate that ceiling is reached in ~10 hours, and ~2.4M rows/day otherwise.
- **Disk:** ~1.25 MB per 1,000 events → ~1.2 GB per million; with default retention the DB grows unbounded.

---

## 4. Recommended optimisations (priority order)

### P1 — Make reads survive the target volume (fixes the scaling ceiling)
1. **Enable tiered retention** (`SIEM_RETENTION_HOT_DAYS`/`_WARM_DAYS`/`_TOTAL_DAYS`). Cap the hot table at days, not rows, so the dashboard/metrics never scan into the multi-second range. This is a configuration change with no code.
2. **Add an FTS5 virtual table for message text** and route `events?q=` / hunt text terms through it, instead of `LIKE '%…%'` full scans (removes the ~480 ms @1M text cost). Requires a background indexer to keep it in sync on ingest.
3. **Remove the per-page `COUNT(*)`** in `page_events` when the caller doesn't need `total` (or make it a cached, periodically-refreshed row estimate) — turns an O(N) scan per event query into O(page).
4. **Cache the expensive aggregates.** `metrics`/`dashboard` run the same full scans on every call; a short TTL cache (e.g. 5–10 s) on `metrics()`/`dashboard()` would collapse ~2 s of repeated scans to ~0 while remaining fresh enough for a SOC board. The `HealthSnapshot`/pulse patterns already demonstrate the intended approach.
5. **Add a pre-aggregated rollup table** (e.g. hourly counts by source/severity/event_type) updated on ingest for the histograms and `events_by_type`/`top_failure_*` metrics, so those queries hit a small table instead of scanning the raw events.

### P2 — Reduce write amplification & improve write behaviour
6. **Consolidate redundant event indexes.** Several indexes are near-duplicates from an analysis standpoint (e.g. the per-column NOCASE `(col, ts)` pairs). Benchmark and drop the ones that never appear in `EXPLAIN QUERY PLAN`; each dropped index speeds inserts. Keep `ts`, `event_type`, `src_ip`, `user`, `source`-family indexes; text/hunt may be better served by FTS5 (P1.2). Prioritise fewer, targeted indexes over 17.
7. **Use `PRAGMA synchronous`/checkpoint tuning and larger ingest batches** to cut commit cost; ensure `wal_autocheckpoint` is set so the WAL doesn't grow unbounded (the 1M build produced a large transient WAL).
8. **Connection pooling:** keep a small pool of read connections instead of one-per-request to amortise setup and share the page cache; keep writes serialized through a single writer connection or rely on `busy_timeout` retries.
9. **Rate shape burst ingestion from devices** (cap concurrent sync writers, use async acknowledgements/queues, larger batches) so the single-writer serialization doesn't translate into multi-second request latency for clients.

### P3 — Short-term / low cost
10. Push the measured slow read queries into `EXPLAIN QUERY PLAN` on this dataset and add or drop indexes accordingly (the `hunt host-prefix+NOT` 512 ms path and `entity: user` 114 ms join are prime candidates).
11. Consider storing timestamps as integer epochs (or adding an integer epoch column) to shrink index/table size and speed range scans; the TEXT-ISO format is larger and lexicographic-only useful.

### P4 — Longer term (if the scope grows toward "enterprise scale")
12. SQLite is a single-writer, single-file engine. If sustained >~2k events/s concurrent burst throughput or >multi-million-row hot tables are needed, a client-server DB (PostgreSQL + TimescaleDB, or a columnar telemetry store like ClickHouse) with a bulk-loading pipeline (e.g. the existing `shipper`/syslog paths already batch) is the matching architecture. Today the app's documented scope ("local lab") aligns with SQLite; the recommendations above extend that envelope substantially without a rewrite.

---

## 5. Reproduction notes

- The repository already ships `scripts/loadtest.py`; it was used for the full-path ingest and read numbers.
- Additional harnesses were added under `bench-scratch/` (throwaway, not committed changes to the app):
  - `microbench.py` — raw write latency percentiles, bulk, concurrent writers, mixed, device scaling.
  - `soak.py` — sustained + burst profiles.
  - `scale_fast.py` — read-handler latency at 100k/400k/1M rows.
  - `scalereads.py` / `concurrent_ingest.py` — alerts-enabled read scaling and real-thread concurrency.
- Result JSONs are retained in `bench-scratch/` (`base100k.json`, `scalereads200k.json`, `scale400k.json`, `scale1M.json`).
- Machine: Python 3.12.6 / SQLite 3.45.3 / Windows 10, 12 CPUs. Absolute latencies will differ on other hardware, but the **O(N) scaling curves and the single-writer concurrency ceiling are architecture-inherent to SQLite** and hold regardless of machine.

*No application source files were modified during this audit.*
