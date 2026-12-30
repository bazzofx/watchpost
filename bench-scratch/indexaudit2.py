#!/usr/bin/env python3
"""Second-pass index audit: show the FULL EXPLAIN QUERY PLAN detail for every query, so we
can see which index is actually CHOSEN (SEARCH...USING INDEX / USING COVERING INDEX) vs merely
listed. Then tally real usage across all queries and list which indexes are never actually sought."""
import sqlite3, sys, re
from datetime import datetime, timedelta, timezone
def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

DB = sys.argv[1] if len(sys.argv) > 1 else "bench-scratch/scale_fast_100000.db"
conn = sqlite3.connect(DB); conn.row_factory = sqlite3.Row
idx = sorted(r[0] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events' AND name LIKE 'idx_events%'"))

now = datetime.now(timezone.utc); since = now - timedelta(hours=24)
day_ago = iso(now - timedelta(days=1)); today = iso(now)
E = "SELECT id, ts, source, host, event_type, outcome, severity, user, src_ip, dest_ip, dest_port, bytes, message, synthetic, batch_id, ingested_at, threat FROM events"

queries = [
    ("get_event by id", "SELECT * FROM events WHERE id = ?", (1,)),
    ("stream batch_id exact", f"{E} WHERE batch_id = ?", ("abc",)),
    ("events no filter page1", f"{E} ORDER BY ts DESC, id DESC LIMIT 100", ()),
    ("events deep offset", f"{E} ORDER BY ts DESC, id DESC LIMIT 100 OFFSET 9000", ()),
    ("user eq nocase", f"{E} WHERE user = ? COLLATE NOCASE ORDER BY ts DESC LIMIT 100", ("u0000",)),
    ("user prefix", f"{E} WHERE user LIKE ? ORDER BY ts DESC LIMIT 100", ("user01%",)),
    ("user like leading", f"{E} WHERE user LIKE ? ORDER BY ts DESC LIMIT 100", ("%0004",)),
    ("host eq", f"{E} WHERE host = ? COLLATE NOCASE ORDER BY ts DESC LIMIT 100", ("h000",)),
    ("src_ip eq", f"{E} WHERE src_ip = ? ORDER BY ts DESC LIMIT 100", ("10.0.0.1",)),
    ("src OR dest ip", f"{E} WHERE (src_ip=? OR dest_ip=?) ORDER BY ts DESC LIMIT 100", ("10.0.0.1","10.0.0.1")),
    ("dest_ip eq", f"{E} WHERE dest_ip = ? ORDER BY ts DESC LIMIT 100", ("10.0.0.2",)),
    ("source eq", f"{E} WHERE source = ? COLLATE NOCASE ORDER BY ts DESC LIMIT 100", ("s",)),
    ("event_type eq", f"{E} WHERE event_type = ? ORDER BY ts DESC LIMIT 100", ("auth_failure",)),
    ("severity IN high,critical", f"{E} WHERE severity IN ('high','critical') ORDER BY ts DESC LIMIT 100", ()),
    ("ts range", f"{E} WHERE ts >= ? AND ts <= ? ORDER BY ts, id", (day_ago, today)),
    ("message LIKE", f"{E} WHERE message LIKE ? ORDER BY ts DESC LIMIT 100", ("%dashboard%",)),
    ("outcome eq", f"{E} WHERE outcome = ? COLLATE NOCASE ORDER BY ts DESC LIMIT 100", ("failure",)),
    ("synthetic=1 COUNT", "SELECT COUNT(*) FROM events WHERE synthetic = 1", ()),
    ("events_total COUNT", "SELECT COUNT(*) FROM events", ()),
    ("ingested >= range COUNT", "SELECT COUNT(*) FROM events WHERE ingested_at >= ?", (iso(since),)),
    ("metric top_failure_ips", "SELECT src_ip,COUNT(*) FROM events WHERE event_type='auth_failure' AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 5", ()),
    ("metric top_failure_users", "SELECT lower(user),COUNT(*) FROM events WHERE event_type='auth_failure' AND user IS NOT NULL GROUP BY lower(user) ORDER BY COUNT(*) DESC LIMIT 5", ()),
    ("metric events_by_type", "SELECT event_type,COUNT(*) FROM events GROUP BY event_type ORDER BY COUNT(*) DESC LIMIT 100", ()),
    ("dash events_per_minute", "SELECT substr(ingested_at,1,16),COUNT(*) FROM events WHERE ingested_at >= ? GROUP BY 1", (iso(now-timedelta(minutes=59)),)),
    ("dash recent_events", f"{E} ORDER BY ts DESC, id DESC LIMIT 60", ()),
    ("alert_timeline histogram", "SELECT substr(ts,1,16),COUNT(*) FROM events WHERE ts >= ? AND ts < ? GROUP BY 1", (iso(now-timedelta(hours=24)), today)),
    ("hunt user+type", f"{E} WHERE user = ? COLLATE NOCASE AND event_type=? ORDER BY ts DESC LIMIT 100", ("u0000","auth_failure")),
    ("hunt ip", f"{E} WHERE (src_ip=? OR dest_ip=?) ORDER BY ts DESC LIMIT 100", ("10.0.0.1","10.0.0.1")),
    ("hunt host prefix + NOT", f"{E} WHERE host LIKE ? AND event_type != ? ORDER BY ts DESC LIMIT 100", ("db%","fw_allow")),
    ("sources source,host", "SELECT source,host,ingested_at,SUM(ingested_at>=?) FROM events GROUP BY source,host ORDER BY ingested_at DESC", (iso(since),)),
    ("retention ingested range", "SELECT id FROM events WHERE ingested_at >= ? AND ingested_at < ?", ("2026-01-01T00:00:00Z","2026-01-02T00:00:00Z")),
    ("report incident timeline", "SELECT id FROM events WHERE ts >= ? AND user=? UNION SELECT id FROM events WHERE ts >= ? AND src_ip=? LIMIT 100", (day_ago,"x",day_ago,"10.0.0.1")),
]

print(f"{'Query':<30} {'detail'}")
print("-"*130)
def plan(sql, args):
    return [p["detail"] for p in conn.execute("EXPLAIN QUERY PLAN "+sql, args)]

usage = {i: [] for i in idx}
rows = []
for label, sql, args in queries:
    det = plan(sql, args)
    rows.append((label, det))
    for line in " | ".join(det).split("USING"):
        m = re.search(r"INDEX (idx_events_\w+)", line)
        if m:
            usage[m.group(1)].append(label)

for label, det in rows:
    first = " | ".join(det)
    print(f"{label:<30} {first[:96]}")

print()
print("=== Index actually sought (SEARCH...USING [COVERING] INDEX) by use ===")
for i in idx:
    used_in = usage[i]
    status = "USED in: " + ", ".join(used_in) if used_in else "*** NOT THE CHOSEN SEEK INDEX ***"
    print(f"  {i:<32} {status}")
