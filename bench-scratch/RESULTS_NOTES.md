# Watchpost DB Performance Audit — measured results (consolidated)

Machine: Python 3.12.6, Windows-10-10.0.19045-SP0, 12 CPUs. SQLite 3.45.3.
DB: WAL, foreign_keys=ON, busy_timeout=10s, isolation_level=None, per-request connections.

## Target workload
100 devices x 1,000 logs/hr = 100,000 logs/hr = 27.8 logs/s avg, 24/7.
=> Table grows 100k/hr, 2.4M/day.

## 1. Write performance (full ingest path, loadtest.py, 100k events, batch=1000)
- Full ingest (parse+normalize+store+per-batch detection): 287.84s = 347 events/s
- of which per-batch detection: 207.7s (72%!)
- Full detection over 100k: 5.8s
- DB ~124.5 MB per 100k rows
=> Full-path sustained 347/s = 13x above the 27.8/s target. Detection dominates (Python), not DB.

## 2. Raw DB-layer writes (microbench, warm)
- Single-row insert (autocommit): 452/s, P50 1.96ms, P95 3.86ms, P99 7.95ms
- Bulk insert (executemany, 1000/batch per txn): ~19,500/s, avg 45.5ms/batch
- 4 concurrent writers: ~15,434/s, 0 lock errors
- Burst (20k, batch=5000): 15,229/s instantaneous
=> DB native bulk throughput ~15-24k/s; single-row autocommit is slow (~450/s).

## 3. Concurrent ingest / device scaling
Concurrent full-ingest path (4 threads, batch=1000, 40k):
- 904 events/s aggregate (still > target)
- BUT req P50 4.4s / P95 6.3s per 1000-event request (vs 0.85s single) -> write latency ~5-7x
Raw concurrent writers (microbench, 20k rows):
- 100 devices: 2,033/s else single-source ~24k/s (~12x worse due to lock contention)
- 250 devices: 1,447/s, 41 lock errors
- 500 devices: 1,703/s, 16 lock errors
- 1000 devices: 1,709/s
=> SQLite single-writer serialization caps multi-device burst throughput ~1.4-2k/s and adds lock waits.

## 4. Sustained soak (50k base + 10k @500/s, batch=2000)
- Stable ~500-880/s across windows, 0 lock errors; DB 49MB
- Burst 20k in 1.3s = 15,229/s, count scan 0.49ms

## 5. Read scaling — THE BOOKBINDING BOTTLENECK (handler+JSON, warm)
No-alert dataset (raw bulk build):
  Read path            100k    400k      1M
  events_no_filter     ~11ms   ~14ms    28ms
  events_user_eq       ~?     22ms      48ms
  events_message_text  ~53ms  193ms     478ms
  hunt_user_type       ~73ms  304ms     773ms
  alerts_list          4ms    4.5ms      4ms
  dashboard            ~99ms  384ms    1124ms
  metrics              ~203ms 847ms    2122ms

Map: aggregates (metrics/dashboard) and text/hunt scans scale ~O(N); at 1M rows metrics=2.1s, dashboard=1.1s.
Reaching 1M rows at target = only 10h of ingestion. Without retention pruning reads degrade within 1 day.
Full (alerts+detection) dataset at 100k: metrics 267ms, dashboard 108ms, message 104ms, hunt host+NOT 512ms.

## Bottlenecks identified
- No connection pooling: every HTTP request opens/closes a fresh SQLite conn.
- Single-writer serialization: BEGIN IMMEDIATE + executemany; concurrent/burst writes bunch up latency.
- Detection runs serialized by process-wide lock and dominate ingest time (Python).
- Read paths run full-table COUNT(*)/GROUP BY (metrics, dashboard): O(N), no caching, no FTS.
- 16 indexes on events -> each insert maintains many; write amplification.
- Retention off by default; even when on, alert-referenced evidence is kept.
OPTIMISATIONS TBD.
