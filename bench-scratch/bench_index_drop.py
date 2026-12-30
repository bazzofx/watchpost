#!/usr/bin/env python3
"""Measure bulk-insert throughput benefit of dropping the 3 redundant event indexes (Item 6).
Compares a DB with the full index set vs one with the 3 redundant indexes removed."""
import os, sys, time, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from watchpost.db import connect, init_schema, iso, transaction
from datetime import datetime, timezone

REDUNDANT = ["idx_events_user", "idx_events_host", "idx_events_batch_nocase"]

def build_conn(path):
    c = connect(path)  # main init_schema now drops the 3 for fresh DBs
    c.isolation_level = None
    return c

def make_rows(n, tag):
    now = iso(datetime.now(timezone.utc))
    return [[now, now, 0, "s", "h", "auth_failure", "failure", "low", f"u{i%2000:04d}",
             "10.0.0.1", "10.0.0.2", f"msg{i}", f"b{i%100}"] for i in range(n)]

COLS = ("ts","ingested_at","synthetic","source","host","event_type","outcome","severity",
        "user","src_ip","dest_ip","message","batch_id")

def bench_insert(dbpath, n, batch, label, extra_indexes=()):
    c = connect(dbpath)
    c.isolation_level = None
    init_schema(c)
    if extra_indexes:
        # re-add the redundant indexes to simulate the OLD schema
        c.execute("CREATE INDEX idx_events_user ON events(user, ts)")
        c.execute("CREATE INDEX idx_events_host ON events(host, ts)")
        c.execute("CREATE INDEX idx_events_batch_nocase ON events(batch_id COLLATE NOCASE, ts)")
    rows = make_rows(n, label)
    t0 = time.perf_counter()
    for i in range(0, n, batch):
        with transaction(c):
            c.executemany(f"INSERT INTO events({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})", rows[i:i+batch])
    wall = time.perf_counter() - t0
    c.close()
    return wall

tmp = tempfile.mkdtemp(prefix="wp-benchidx-")
N = 200000
BATCH = 5000

def run(dbname, extra):
    p = os.path.join(tmp, dbname)
    w1 = bench_insert(p, N, BATCH, "x", extra_indexes=extra)
    # second run on a fresh db (warm fs) for stability
    p2 = os.path.join(tmp, dbname+"_2")
    w2 = bench_insert(p2, N, BATCH, "x", extra_indexes=extra)
    return (N/w1, N/w2)

old1, old2 = run("old", extra=["user","host","batch"])
new1, new2 = run("new", extra=[])

print(f"Bulk insert {N:,} rows, batch={BATCH} (two runs each):")
print(f"  OLD (20 idx): {old1:>8,.0f} rows/s, {old2:>8,.0f} rows/s  -> avg {((old1+old2)/2):,.0f}")
print(f"  NEW (17 idx): {new1:>8,.0f} rows/s, {new2:>8,.0f} rows/s  -> avg {((new1+new2)/2):,.0f}")
print(f"  speedup: {(new1+new2)/(old1+old2):.2f}x")
