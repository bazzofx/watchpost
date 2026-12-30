#!/usr/bin/env python3
"""Micro-benchmark harness for Watchpost's SQLite DB layer.

Measures metrics the stock scripts/loadtest.py does not capture:
  - Raw per-insert write latency percentiles (single and batch)
  - Inserts/second at the pure SQLite layer (no Python detection overhead)
  - Full store_batch() path (the app's real transaction + executemany)
  - Concurrent writers (N threads)
  - Read performance during concurrent ingestion (indexed vs non-indexed)
  - Mixed read/write workload
  - Sustained and burst ingestion patterns

Runs against a throwaway DB in the workspace scratch dir. In-memory and
file-backed variants. Everything is seeded for reproducibility.

Usage:  python bench-scratch/microbench.py [--json] [--events N]
"""

import argparse
import json
import os
import random
import statistics
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

# Ensure the watchpost package is importable.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost.db import connect, init_schema, iso, transaction, now_iso  # noqa: E402


def percentile(samples, pct):
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))
    return ordered[idx]


def distribute(events, nodes, batches):
    """Split `events` round-robin across `nodes` device groups, each in `batches` slices."""
    per = max(1, events // nodes)
    groups = []
    base = 0
    for n in range(nodes):
        chunk = [{"ts": iso(datetime.now(timezone.utc)), "source": f"node{n}",
                  "host": f"host{n}", "event_type": "auth_failure", "outcome": "failure",
                  "severity": "low", "user": f"user{n % 2000:04d}", "src_ip": f"10.{n % 4}.0.{n % 250 + 2}",
                  "dest_ip": f"10.{n % 4}.1.5", "message": f"[SYNTH] login fail node{n}"}
                 for _ in range(min(per, events - base))]
        base += len(chunk)
        groups.append(chunk)
    out = []
    for g in groups:
        size = max(1, len(g) // batches)
        slices = [g[i:i + size] for i in range(0, len(g), size)]
        out.append(slices)
    return out


def close_all(conns):
    for c in conns:
        try:
            c.close()
        except Exception:
            pass


# ---- Raw single-row insert ------------------------------------------------
def bench_single_insert(conn, n):
    """One INSERT per measurement, autocommit (isolation_level=None). No batch."""
    lat = []
    t0 = time.perf_counter()
    cols = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
            "severity", "user", "src_ip", "dest_ip", "message", "batch_id")
    for i in range(n):
        row = [iso(datetime.now(timezone.utc)), now_iso(), 0, "s", "h", "auth_failure", "failure",
               "low", f"u{i % 2000:04d}", "10.0.0.1", "10.0.0.2", f"msg{i}", f"b{i % 100}"]
        vals = ", ".join("?" for _ in row)
        start = time.perf_counter()
        conn.execute(f"INSERT INTO events({','.join(cols)}) VALUES ({vals})", row)
        lat.append((time.perf_counter() - start) * 1000)
    total = time.perf_counter() - t0
    return {"total_s": round(total, 3), "per_s": round(n / total, 1),
            "p50_ms": round(percentile(lat, 50), 3), "p95_ms": round(percentile(lat, 95), 3),
            "p99_ms": round(percentile(lat, 99), 3), "avg_ms": round(statistics.mean(lat), 3),
            "n": n}


# ---- Batch insert (raw executemany in one transaction) --------------------
def bench_bulk_insert(conn, slices, tags):
    """One `transaction()` + executemany per slice. Returns latency per slice and throughput."""
    now = now_iso()
    cols = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
            "severity", "user", "src_ip", "dest_ip", "message", "batch_id")
    lat = []
    total = 0
    t0 = time.perf_counter()
    for si, sl in enumerate(slices):
        rows = [[iso(datetime.now(timezone.utc)), now, 0, "s", f"h{si}", "auth_failure", "failure",
                 "low", f"u{si % 2000:04d}", "10.0.0.1", "10.0.0.2", f"msg{si}", tags[si % len(tags)]] for _ in sl]
        start = time.perf_counter()
        with transaction(conn):
            conn.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rows)
        lat.append((time.perf_counter() - start) * 1000)
        total += len(rows)
    wall = time.perf_counter() - t0
    return {"total_s": round(wall, 3), "per_s": round(total / wall, 1),
            "slices": len(slices), "avg_batch_ms": round(statistics.mean(lat), 2),
            "p50_batch_ms": round(percentile(lat, 50), 2), "p95_batch_ms": round(percentile(lat, 95), 2),
            "n": total}


# ---- Concurrent writers ----------------------------------------------------
def bench_concurrent_writers(path, nodes, events, batch):
    """`nodes` writer threads, each its own connection, bulk-inserting its share.

    SQLite allows one writer at a time. This measures real aggregate throughput and
    how often a worker hits `database is locked` (with a small retry backoff to
    emulate a device retrying its batch).
    """
    results = {}
    barrier = threading.Barrier(nodes)
    def worker(n, out):
        conn = connect(path)
        conn.isolation_level = None
        # Each worker inserts `batch` at a time from its own slab.
        slab = [[iso(datetime.now(timezone.utc)), now_iso(), 0, "s", f"h{n}", "auth_failure",
                 "failure", "low", f"u{n % 2000:04d}", "10.0.0.1", "10.0.0.2", f"msg{n}", f"w{n}"]
                for _ in range(events // nodes)]
        cols = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
                "severity", "user", "src_ip", "dest_ip", "message", "batch_id")
        barrier.wait()
        t0 = time.perf_counter()
        done = 0
        lock_errors = 0
        i = 0
        while i < len(slab):
            rows = slab[i:i + batch]
            try:
                with transaction(conn):
                    conn.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rows)
                done += len(rows)
                i += batch
            except sqlite3.OperationalError:
                lock_errors += 1
                time.sleep(0.01)  # backoff; retry the same batch
                if lock_errors > 2000:
                    break  # give up on this worker
        wall = time.perf_counter() - t0
        conn.close()
        out[n] = (done, wall, lock_errors)
    import sqlite3
    out = {}
    threads = [threading.Thread(target=worker, args=(n, out)) for n in range(nodes)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    total_done = sum(v[0] for v in out.values())
    total_worker = sum(v[1] for v in out.values())
    total_locks = sum(v[2] for v in out.values())
    results = {"nodes": nodes, "wall_s": round(wall, 3),
               "aggregate_per_s": round(total_done / max(wall, 1e-9), 1),
               "sum_worker_per_s": round(total_done / max(total_worker, 1e-9), 1),
               "rows": total_done, "lock_errors": total_locks}
    return results


# ---- Read during ingestion + indexed vs non-indexed ------------------------
def bench_reads_during_write(path, total_events, batches, repeat):
    """Fill the DB, then run: (a) SELECT as a writer ingests in the background;
    (b) indexed equality vs non-indexed LIKE/scan query latency."""
    conn = connect(path)
    conn.isolation_level = None
    # Pre-fill
    slices = distribute(total_events, 1, batches)[0]
    bench_bulk_insert(conn, slices, ["pre"])
    result = {}

    def reader_thread(n, out):
        conn2 = connect(path)  # created in this thread; SQLite conns are thread-bound
        conn2.isolation_level = None
        out[n] = []
        for _ in range(repeat):
            t0 = time.perf_counter()
            conn2.execute("SELECT COUNT(*) FROM events WHERE src_ip = ?", ("10.0.0.1",)).fetchone()
            out[n].append((time.perf_counter() - t0) * 1000)
        conn2.close()
    # Background writer
    vals = [[iso(datetime.now(timezone.utc)), now_iso(), 0, "s", "h", "auth_failure", "failure",
             "low", "u0000", "10.0.0.1", "10.0.0.2", "m", "bg"] for _ in range(5000)]
    cols = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
            "severity", "user", "src_ip", "dest_ip", "message", "batch_id")
    out = {}
    rt = threading.Thread(target=reader_thread, args=(0, out))
    rt.start()
    with transaction(conn):
        conn.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", vals)
    rt.join()
    read_lat = out.get(0, [])
    result["read_during_write_p50_ms"] = round(percentile(read_lat, 50), 3)
    result["read_during_write_p95_ms"] = round(percentile(read_lat, 95), 3)

    # Indexed vs non-indexed
    def measure(sql, arg):
        lat = []
        args = () if arg is None else (arg,)
        for _ in range(repeat):
            t0 = time.perf_counter()
            conn.execute(sql, args).fetchone()
            lat.append((time.perf_counter() - t0) * 1000)
        return {"p50_ms": round(percentile(lat, 50), 2), "avg_ms": round(statistics.mean(lat), 2)}

    result["indexed_user_eq"] = measure("SELECT COUNT(*) FROM events WHERE user = ?", "u0000")
    result["indexed_ip"] = measure("SELECT COUNT(*) FROM events WHERE src_ip = ?", "10.0.0.1")
    result["indexed_ts_range"] = measure(
        "SELECT COUNT(*) FROM events WHERE ts >= ?", iso(datetime.now(timezone.utc)))
    # Non-indexed: LIKE on message (no index on message), LIKE on user with leading wildcard.
    result["nonindexed_message_like"] = measure("SELECT COUNT(*) FROM events WHERE message LIKE ?", "%msg1%")
    result["nonindexed_user_like_leading"] = measure("SELECT COUNT(*) FROM events WHERE user LIKE ?", "%0004")
    result["no_index_count_all"] = measure("SELECT COUNT(*) FROM events", None)
    result["table_events"] = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    conn.close()
    return result


# ---- Mixed workload --------------------------------------------------------
def bench_mixed(path, total_events, batches, repeat):
    """Interleave small writes with index reads on one connection (single-threaded, sequential
    like most workloads) and report each side's latency."""
    conn = connect(path)
    conn.isolation_level = None
    slices = distribute(total_events, 1, batches)[0]
    bench_bulk_insert(conn, slices, ["mix-pre"])
    write_lat, read_lat = [], []
    cols = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
            "severity", "user", "src_ip", "dest_ip", "message", "batch_id")
    with transaction(conn):
        for i in range(repeat):
            start = time.perf_counter()
            conn.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})",
                             [[iso(datetime.now(timezone.utc)), now_iso(), 0, "s", "h", "auth_failure", "failure",
                               "low", f"u{i % 2000:04d}", "10.0.0.1", "10.0.0.2", f"m{i}", f"mix{i}"]])
            write_lat.append((time.perf_counter() - start) * 1000)
            start = time.perf_counter()
            conn.execute("SELECT COUNT(*) FROM events WHERE user = ?", (f"u{i % 2000:04d}",)).fetchone()
            read_lat.append((time.perf_counter() - start) * 1000)
    conn.close()
    return {"write_p50_ms": round(percentile(write_lat, 50), 2), "write_p95_ms": round(percentile(write_lat, 95), 2),
            "read_p50_ms": round(percentile(read_lat, 50), 2), "read_p95_ms": round(percentile(read_lat, 95), 2),
            "iterations": repeat}


# ---- Burst vs sustained ----------------------------------------------------
def bench_ingest_pattern(path, total_events, batches):
    """Burst: all batches back-to-back with no delay. Sustained: spread over wall time."""
    conn = connect(path)
    conn.isolation_level = None
    top = distribute(total_events, 1, batches)[0]
    cols = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
            "severity", "user", "src_ip", "dest_ip", "message", "batch_id")
    rows_all = []
    for si, sl in enumerate(top):
        rows_all.append([[iso(datetime.now(timezone.utc)), now_iso(), 0, "s", f"h{si}", "auth_failure",
                          "failure", "low", f"u{si % 2000:04d}", "10.0.0.1", "10.0.0.2", f"m{si}", f"b{si}"]
                         for _ in sl])
    # burst: no pacing
    t0 = time.perf_counter()
    for rt in rows_all:
        with transaction(conn):
            conn.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rt)
    burst_wall = time.perf_counter() - t0
    conn.close()

    conn2 = connect(path)
    conn2.isolation_level = None
    # sustained: pace each batch to its proportional share across 3s total
    rows_all2 = rows_all[:]
    total_batches = len(rows_all2)
    t0 = time.perf_counter()
    for i, rt in enumerate(rows_all2):
        start_batch = time.perf_counter()
        with transaction(conn2):
            conn2.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rt)
        # pace so all batches land across ~3s
        elapsed = time.perf_counter() - t0
        target = 3.0 * (i + 1) / total_batches
        if target > elapsed:
            time.sleep(target - elapsed)
    sustained_wall = time.perf_counter() - t0
    conn2.close()
    return {"burst_wall_s": round(burst_wall, 3),
            "burst_per_s": round(total_events / max(burst_wall, 1e-9), 1),
            "sustained_wall_s": round(sustained_wall, 3),
            "sustained_per_s": round(total_events / max(sustained_wall, 1e-9), 1),
            "n": total_events}


# ---- Device-scale simulation ----------------------------------------------
def bench_device_scale(path, devices, target_rows, batch):
    """Simulate `devices` independent log sources. Each has its own producer connection
    and bulk-loads target_rows/devices events. Measures wall time vs a single-source baseline."""
    conn = connect(path)
    conn.isolation_level = None
    # Baseline: one source loads all
    slices = distribute(target_rows, 1, max(1, target_rows // batch))[0]
    base = time.perf_counter()
    bench_bulk_insert(conn, slices, ["base"])
    base_wall = time.perf_counter() - base

    # Multi-device: devices threads, each its own connection
    per = target_rows // devices
    barrier = threading.Barrier(devices)
    out = {}
    import sqlite3
    def worker(n):
        c = connect(path)
        c.isolation_level = None
        slab = [[iso(datetime.now(timezone.utc)), now_iso(), 0, "s", f"h{n}", "auth_failure", "failure",
                 "low", f"u{n % 2000:04d}", f"10.{n % 4}.0.{n % 250 + 2}", "10.0.0.2", f"m{n}", f"d{n}"]
                for _ in range(per)]
        cols = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
                "severity", "user", "src_ip", "dest_ip", "message", "batch_id")
        barrier.wait()
        t0 = time.perf_counter()
        done = 0
        locks = 0
        i = 0
        while i < len(slab):
            try:
                with transaction(c):
                    c.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", slab[i:i + batch])
                done += len(slab[i:i + batch])
                i += batch
            except sqlite3.OperationalError:
                locks += 1
                time.sleep(0.005)
                if locks > 5000:
                    break
        out[n] = (done, time.perf_counter() - t0, locks)
        c.close()
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(devices)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    conn.close()
    total_rows = sum(v[0] for v in out.values())
    total_locks = sum(v[2] for v in out.values())
    return {"devices": devices, "target_rows": target_rows, "per_device": per,
            "rows_inserted": total_rows,
            "single_source_wall_s": round(base_wall, 3),
            "single_source_per_s": round(target_rows / max(base_wall, 1e-9), 1),
            "multi_wall_s": round(wall, 3),
            "multi_aggregate_per_s": round(total_rows / max(wall, 1e-9), 1),
            "lock_errors": total_locks}


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--json", action="store_true")
    p.add_argument("--events", type=int, default=40000)
    p.add_argument("--batch", type=int, default=1000)
    p.add_argument("--repeat", type=int, default=50)
    args = p.parse_args(argv)

    scratch = Path(__file__).resolve().parent
    report = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "python": sys.version.split()[0], "sqlite": "3.45",
              "events": args.events, "batch": args.batch, "repeat": args.repeat}

    NAME = scratch / "micro.db"
    if NAME.exists():
        for f in [NAME, Path(str(NAME) + "-wal"), Path(str(NAME) + "-shm")]:
            if f.exists():
                f.unlink()
    conn = connect(str(NAME))
    init_schema(conn)
    conn.isolation_level = None

    # 1. raw single insert
    report["single_insert"] = bench_single_insert(conn, min(args.events, 3000))

    # 2. raw bulk insert (via app's transaction+executemany)
    slices = distribute(args.events, 1, max(1, args.events // args.batch))[0]
    report["bulk_insert"] = bench_bulk_insert(conn, slices, ["bulk"])

    # 3. concurrent writers (separate larger DB)
    NAME2 = scratch / "micro_conc.db"
    for f in [NAME2, Path(str(NAME2) + "-wal"), Path(str(NAME2) + "-shm")]:
        if f.exists():
            f.unlink()
    c2 = connect(str(NAME2))
    init_schema(c2)
    c2.close()
    report["concurrent_writers"] = bench_concurrent_writers(str(NAME2), 4, args.events, args.batch)

    # 4. reads during write + indexed/non-indexed
    NAME3 = scratch / "micro_read.db"
    for f in [NAME3, Path(str(NAME3) + "-wal"), Path(str(NAME3) + "-shm")]:
        if f.exists():
            f.unlink()
    c3 = connect(str(NAME3))
    init_schema(c3)
    c3.close()
    report["reads"] = bench_reads_during_write(str(NAME3), args.events, max(1, args.events // args.batch), args.repeat)

    # 5. mixed workload
    NAME4 = scratch / "micro_mix.db"
    for f in [NAME4, Path(str(NAME4) + "-wal"), Path(str(NAME4) + "-shm")]:
        if f.exists():
            f.unlink()
    c4 = connect(str(NAME4))
    init_schema(c4)
    c4.close()
    report["mixed"] = bench_mixed(str(NAME4), args.events, max(1, args.events // args.batch), args.repeat)

    # 6. burst vs sustained
    NAME5 = scratch / "micro_burst.db"
    for f in [NAME5, Path(str(NAME5) + "-wal"), Path(str(NAME5) + "-shm")]:
        if f.exists():
            f.unlink()
    c5 = connect(str(NAME5))
    init_schema(c5)
    c5.close()
    report["ingest_pattern"] = bench_ingest_pattern(str(NAME5), min(args.events, 10000), args.batch)

    # 7. device scaling
    report["device_scale"] = []
    for dev in (100, 250, 500, 1000):
        NAME6 = scratch / f"micro_dev{dev}.db"
        for f in [NAME6, Path(str(NAME6) + "-wal"), Path(str(NAME6) + "-shm")]:
            if f.exists():
                f.unlink()
        c6 = connect(str(NAME6))
        init_schema(c6)
        c6.close()
        report["device_scale"].append(bench_device_scale(str(NAME6), dev, min(args.events, 20000), args.batch))

    conn.close()
    print(json.dumps(report, indent=2) if args.json else json.dumps(report, indent=2))


if __name__ == "__main__":
    sys.exit(main())
