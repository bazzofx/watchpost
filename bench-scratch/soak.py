#!/usr/bin/env python3
"""Sustained-workload soak test for Watchpost's DB layer.

Drives continuous ingestion at a target rate and captures stability: per-window
throughput, latency percentiles, DB/WAL size growth, and any lock errors. Also runs
a burst phase to observe behavior on sudden volume spikes.

Run: python bench-scratch/soak.py --events 120000 --target_per_s 100 --batch 2000
"""

import argparse
import json
import os
import random
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost.db import connect, init_schema, iso, now_iso, transaction  # noqa: E402


def percentile(samples, pct):
    if not samples:
        return 0.0
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


def make_events(count, base_source):
    now = iso(datetime.now(timezone.utc))
    rows = []
    for i in range(count):
        rows.append([now, now_iso(), 0, base_source, f"h{i % 800:03d}", "auth_failure", "failure",
                     "low", f"user{i % 2000:04d}", f"10.{i % 4}.0.{i % 250 + 2}", "10.0.0.2",
                     f"[SYNTH] fail {base_source} {i}", f"b{i % 1000}"])
    return rows


COLS = ("ts", "ingested_at", "synthetic", "source", "host", "event_type", "outcome",
        "severity", "user", "src_ip", "dest_ip", "message", "batch_id")


def db_size(path):
    total = 0
    for f in (path, str(path) + "-wal", str(path) + "-shm"):
        try:
            total += os.path.getsize(f)
        except OSError:
            pass
    return total


def soak(path, total_events, target_per_s, batch, window_s):
    """Continuous ingestion at ~target_per_s. Measures per-window throughput and batch latency."""
    conn = connect(path)
    conn.isolation_level = None
    n_batches = max(1, total_events // batch)
    # Pre-generate the batches so DB timing is isolated from event generation.
    windows = []
    lat = []
    lock_errors = 0
    t0 = time.perf_counter()
    produced = 0
    batches_done = 0
    window_start = t0
    window_rows = 0
    for _ in range(n_batches):
        rows = make_events(batch, "soak")
        # pace to meet the target (relative to the start of the run)
        target_elapsed = produced / target_per_s if target_per_s else produced / 1e9
        while time.perf_counter() - t0 < target_elapsed - 0.001:
            time.sleep(0.0005)
        b0 = time.perf_counter()
        try:
            with transaction(conn):
                conn.executemany(f"INSERT INTO events({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})", rows)
            lat.append((time.perf_counter() - b0) * 1000)
            produced += len(rows)
            batches_done += 1
            window_rows += len(rows)
        except Exception:
            lock_errors += 1
        # close a window
        if time.perf_counter() - window_start >= window_s:
            wall = time.perf_counter() - window_start
            windows.append({"window_rows": window_rows, "per_s": round(window_rows / max(wall, 1e-9), 1),
                            "wall_s": round(wall, 2)})
            window_start = time.perf_counter()
            window_rows = 0
    wall = time.perf_counter() - t0
    if window_rows:
        windows.append({"window_rows": window_rows,
                        "per_s": round(window_rows / max(time.perf_counter() - window_start, 1e-9), 1),
                        "wall_s": round(time.perf_counter() - window_start, 2)})
    conn.close()
    return {
        "target_per_s": target_per_s, "batch": batch, "total_events": produced,
        "wall_s": round(wall, 3), "actual_per_s": round(produced / max(wall, 1e-9), 1),
        "batch_p50_ms": round(percentile(lat, 50), 2), "batch_p95_ms": round(percentile(lat, 95), 2),
        "batch_p99_ms": round(percentile(lat, 99), 2), "lock_errors": lock_errors,
        "windows": windows,
    }


def burst(path, total_events, batch):
    """Load all events back-to-back with no pacing then measure throughput and read latency right after."""
    conn = connect(path)
    conn.isolation_level = None
    t0 = time.perf_counter()
    done = 0
    for i in range(0, total_events, batch):
        with transaction(conn):
            conn.executemany(f"INSERT INTO events({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})",
                             make_events(min(batch, total_events - i), "burst"))
        done += min(batch, total_events - i)
    wall = time.perf_counter() - t0
    # immediate cold-ish read right after loading
    r0 = time.perf_counter()
    conn.execute("SELECT COUNT(*) FROM events").fetchone()
    count_ms = (time.perf_counter() - r0) * 1000
    conn.close()
    return {"wall_s": round(wall, 3), "per_s": round(done / max(wall, 1e-9), 1),
            "count_scan_ms": round(count_ms, 2), "events": done}


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--json", action="store_true")
    p.add_argument("--events", type=int, default=120000)
    p.add_argument("--target_per_s", type=float, default=100.0)
    p.add_argument("--batch", type=int, default=2000)
    p.add_argument("--window_s", type=int, default=10)
    p.add_argument("--burst_events", type=int, default=20000)
    args = p.parse_args(argv)
    scratch = Path(__file__).resolve().parent
    report = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

    dbA = scratch / "soak.db"
    for f in [dbA, Path(str(dbA) + "-wal"), Path(str(dbA) + "-shm")]:
        if f.exists():
            f.unlink()
    c = connect(str(dbA))
    init_schema(c)
    c.close()

    # Fill some base volume first so the soak runs on a non-trivial table.
    c = connect(str(dbA))
    c.isolation_level = None
    with transaction(c):
        c.executemany(f"INSERT INTO events({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})",
                      make_events(50000, "baseline"))
    c.close()
    report["base_rows"] = 50000

    report["soak"] = soak(str(dbA), args.events, args.target_per_s, args.batch, args.window_s)
    report["db_bytes_after_soak"] = db_size(str(dbA))

    dbB = scratch / "burst.db"
    for f in [dbB, Path(str(dbB) + "-wal"), Path(str(dbB) + "-shm")]:
        if f.exists():
            f.unlink()
    c = connect(str(dbB))
    init_schema(c)
    c.close()
    report["burst"] = burst(str(dbB), args.burst_events, 5000)

    print(json.dumps(report, indent=2) if args.json else json.dumps(report, indent=2))


if __name__ == "__main__":
    sys.exit(main())
