#!/usr/bin/env python3
"""Index-usage audit: run EXPLAIN QUERY PLAN over every distinct 'events' query the app
issues, against a populated DB, and report which of the 17 indexes each query uses
(often none = full scan). Mirrors queries.py, hunt.py, engine.py, sources.py etc.

Run: python bench-scratch/indexaudit.py [db]
"""
import sqlite3
import sys
from pathlib import Path

DB = sys.argv[1] if len(sys.argv) > 1 else "bench-scratch/scale_fast_100000.db"
from datetime import datetime, timedelta, timezone
def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

conn = sqlite3.connect(DB)
conn.row_factory = sqlite3.Row

idx = sorted(r[0] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events' AND name LIKE 'idx_events%'"))
print("All event indexes:", idx, "\n")

# Each entry: (label, sql, args). These are the real query shapes from the codebase.
now = datetime.now(timezone.utc)
since = now - timedelta(hours=24)
day_ago = iso(now - timedelta(days=1))
today = iso(now)
E = """
SELECT id, ts, source, host, event_type, outcome, severity, user, src_ip, dest_ip,
       dest_port, bytes, message, synthetic, batch_id, ingested_at, threat FROM events"""

queries = [
    ("events: by id (get_event)", "SELECT * FROM events WHERE id = ?", (1,)),
    ("events: batch_id exact (stream)", f"{E} WHERE batch_id = ?", ("abc123",)),
    ("events: batch_id nocase prefix", f"{E} WHERE batch_id LIKE ?", ("abc%",)),
    ("events: no filter first page", f"{E} ORDER BY ts DESC, id DESC LIMIT 100", ()),
    ("events: no filter deep offset", f"{E} ORDER BY ts DESC, id DESC LIMIT 100 OFFSET 9000", ()),
    ("events: user eq nocase", f"{E} WHERE user = ? COLLATE NOCASE ORDER BY ts DESC, id DESC LIMIT 100", ("u0000",)),
    ("events: user prefix", f"{E} WHERE user LIKE ? ORDER BY ts DESC, id DESC LIMIT 100", ("user01%",)),
    ("events: user like leading", f"{E} WHERE user LIKE ? ORDER BY ts DESC, id DESC LIMIT 100", ("%0004",)),
    ("events: host eq", f"{E} WHERE host = ? COLLATE NOCASE ORDER BY ts DESC, id DESC LIMIT 100", ("h000",)),
    ("events: src_ip eq", f"{E} WHERE src_ip = ? ORDER BY ts DESC, id DESC LIMIT 100", ("10.0.0.1",)),
    ("events: src OR dest ip", f"{E} WHERE (src_ip = ? OR dest_ip = ?) ORDER BY ts DESC, id DESC LIMIT 100", ("10.0.0.1","10.0.0.1")),
    ("events: dest_ip eq", f"{E} WHERE dest_ip = ? ORDER BY ts DESC, id DESC LIMIT 100", ("10.0.0.2",)),
    ("events: source eq nocase", f"{E} WHERE source = ? COLLATE NOCASE ORDER BY ts DESC, id DESC LIMIT 100", ("s",)),
    ("events: event_type eq", f"{E} WHERE event_type = ? ORDER BY ts DESC, id DESC LIMIT 100", ("auth_failure",)),
    ("events: severity rank", f"{E} WHERE severity IN ('high','critical') ORDER BY ts DESC, id DESC LIMIT 100", ()),
    ("events: ts range (hist/backtest)", f"{E} WHERE ts >= ? AND ts <= ? ORDER BY ts, id", (day_ago, today)),
    ("events: message LIKE text", f"{E} WHERE message LIKE ? ORDER BY ts DESC, id DESC LIMIT 100", ("%dashboard%",)),
    ("events: outcome eq nocase", f"{E} WHERE outcome = ? COLLATE NOCASE ORDER BY ts DESC, id DESC LIMIT 100", ("failure",)),
    ("events: synthetic eq", "SELECT COUNT(*) FROM events WHERE synthetic = 1", ()),
    ("events_total COUNT(*) [metrics/dashboard/health]", "SELECT COUNT(*) FROM events", ()),
    ("events_ingested_range", "SELECT COUNT(*) FROM events WHERE ingested_at >= ?", (iso(since),)),
    ("metrics: top_failure_ips", "SELECT src_ip, COUNT(*) FROM events WHERE event_type='auth_failure' AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY COUNT(*) DESC, src_ip LIMIT 5", ()),
    ("metrics: top_failure_users", "SELECT lower(user), COUNT(*) FROM events WHERE event_type='auth_failure' AND user IS NOT NULL GROUP BY lower(user) ORDER BY COUNT(*) DESC LIMIT 5", ()),
    ("metrics: events_by_type", "SELECT event_type, COUNT(*) FROM events GROUP BY event_type ORDER BY COUNT(*) DESC LIMIT 100", ()),
    ("metrics: distinct src_ip count", "SELECT COUNT(DISTINCT src_ip) FROM events WHERE event_type='auth_failure' AND src_ip IS NOT NULL", ()),
    ("metrics: distinct user count", "SELECT COUNT(DISTINCT lower(user)) FROM events WHERE event_type='auth_failure' AND user IS NOT NULL", ()),
    ("dashboard: events_per_minute", "SELECT substr(ingested_at,1,16), COUNT(*) FROM events WHERE ingested_at >= ? GROUP BY 1", (iso(now - timedelta(minutes=59)),)),
    ("dashboard: recent_events", f"{E} ORDER BY ts DESC, id DESC LIMIT 60", ()),
    ("alert_timeline: event histogram", "SELECT substr(ts,1,16), COUNT(*) FROM events WHERE ts >= ? AND ts < ? GROUP BY 1", (iso(now - timedelta(hours=24)), today)),
    ("hunt: user+type", f"{E} WHERE user = ? COLLATE NOCASE AND event_type = ? ORDER BY ts DESC, id DESC LIMIT 100", ("u0000","auth_failure")),
    ("hunt: ip", f"{E} WHERE (src_ip = ? OR dest_ip = ?) ORDER BY ts DESC, id DESC LIMIT 100", ("10.0.0.1","10.0.0.1")),
    ("hunt: host prefix + NOT type", f"{E} WHERE host LIKE ? AND event_type != ? ORDER BY ts DESC, id DESC LIMIT 100", ("db%","fw_allow")),
    ("sources: by (source,host) newest", "SELECT source, host, ingested_at, SUM(ingested_at>=?) AS recent FROM events GROUP BY source, host ORDER BY ingested_at DESC", (iso(since),)),
    ("retention: by ingested range", "SELECT id FROM events WHERE ingested_at >= ? AND ingested_at < ?", ("2026-01-01T00:00:00Z","2026-01-02T00:00:00Z")),
]

def detail_plan(sql, args):
    plans = conn.execute("EXPLAIN QUERY PLAN " + sql, args).fetchall()
    return [p["detail"] for p in plans]

def used_index(sql, args, target=None):
    det = " ".join(detail_plan(sql, args))
    idxs = [i for i in idx if i in det]
    scan = "SCAN" in det
    return idxs, scan, det

print(f"{'Query':<34} {'idx used':<55} {'scan'}")
print("-"*130)
for label, sql, args in queries:
    try:
        idxs, scan, det = used_index(sql, args)
        tag = "FULL SCAN" if scan and not idxs else ("index-scan" if scan else "index-seek")
        print(f"{label:<34} {','.join(idxs)[:54]:<55} {tag}")
    except Exception as e:
        print(f"{label:<34} ERROR: {e}")
print()
print("KEY: FULL SCAN = no index serves it / covers it (O(N)).")
