#!/usr/bin/env python3
"""Confirm the 3 redundant index candidates are never the chosen seek.
Builds a small populated DB, runs the exact report/hunt/search queries that touch
user/host/batch, and prints which index each truly seeks. Skips dropping anything."""
import sqlite3, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from watchpost.db import connect, init_schema, iso
from datetime import datetime, timezone

DB = ROOT / "bench-scratch" / "idxcheck.db"
for f in [DB, Path(str(DB)+"-wal"), Path(str(DB)+"-shm")]:
    if f.exists(): f.unlink()

conn = connect(str(DB)); conn.isolation_level = None; init_schema(conn)
now = iso(datetime.now(timezone.utc))
rows = [[now, now, 0, "s", "h1", "auth_failure", "failure", "low", "alice", "10.0.0.1", "10.0.0.2", "m"] for _ in range(2000)] + \
       [[now, now, 0, "s", "h2", "auth_failure", "failure", "high", "bob", "10.0.0.3", "10.0.0.4", "x"] for _ in range(2000)]
cols = ("ts","ingested_at","synthetic","source","host","event_type","outcome","severity","user","src_ip","dest_ip","message")
conn.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rows)
conn.commit()

def plan(sql, args=()):
    return [p["detail"] for p in conn.execute("EXPLAIN QUERY PLAN "+sql, args)]

queries = [
    ("report timeline user IN", "SELECT id FROM events WHERE ts>=? AND ts<=? AND user COLLATE NOCASE IN (?) ORDER BY ts,id", (now,now,"alice")),
    ("report timeline host IN", "SELECT id FROM events WHERE ts>=? AND ts<=? AND host COLLATE NOCASE IN (?) ORDER BY ts,id", (now,now,"h1")),
    ("report timeline src_ip IN", "SELECT id FROM events WHERE ts>=? AND ts<=? AND src_ip IN (?) ORDER BY ts,id", (now,now,"10.0.0.1")),
    ("hunt user+type", "SELECT id FROM events WHERE user=? COLLATE NOCASE AND event_type=? ORDER BY ts DESC,id DESC", ("alice","auth_failure")),
    ("hunt host prefix", "SELECT id FROM events WHERE host LIKE ? ORDER BY ts DESC,id DESC", ("h%",)),
    ("search user eq", "SELECT id FROM events WHERE user=? COLLATE NOCASE ORDER BY ts DESC,id DESC", ("alice",)),
    ("search host eq", "SELECT id FROM events WHERE host=? COLLATE NOCASE ORDER BY ts DESC,id DESC", ("h1",)),
    ("stream batch_id exact", "SELECT id FROM events WHERE batch_id=?", ("abc",)),
]
print("=== EXPLAIN check: do binary idx_events_user / idx_events_host / idx_events_batch_nocase get sought? ===")
for label, sql, args in queries:
    det = plan(sql, args)
    print(f"  {label:28s} {' | '.join(det)[:110]}")

idx = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events' AND name LIKE 'idx_events%'")]
print("\nCurrent indexes:", idx)
conn.close()
