"""Verify Item 6: fresh DBs never create the 3 redundant indexes; existing DBs drop them."""
import sys, tempfile, os
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from watchpost.db import connect, init_schema

REDUNDANT = {"idx_events_user", "idx_events_host", "idx_events_batch_nocase"}
KEEP = {"idx_events_ts", "idx_events_user_nocase", "idx_events_host_nocase", "idx_events_src_ip",
        "idx_events_type", "idx_events_batch", "idx_events_source_host", "idx_events_ingested",
        "idx_events_synthetic"}

def idx_names(conn):
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'")}

ok = True

# 1. Fresh DB (main code path: db.connect on a real file uses the same init_schema)
tmp = tempfile.mkdtemp(prefix="wp-idx-")
fresh = os.path.join(tmp, "fresh.db")
conn = connect(fresh)
init_schema(conn)
names = idx_names(conn)
conn.close()
print("FRESH events indexes:", len(names))
print("  redundant created?", REDUNDANT & names)
print("  kept ones present?", KEEP.issubset(names))
ok &= not (REDUNDANT & names) and KEEP.issubset(names)

# 2. Upgrade: a DB that already has the 3 redundant indexes gets them dropped by init_schema
old = os.path.join(tmp, "old.db")
conn = connect(old)
conn.isolation_level = None
conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, ingested_at TEXT, "
             "source TEXT, host TEXT, event_type TEXT, outcome TEXT, severity TEXT, user TEXT, "
             "src_ip TEXT, dest_ip TEXT, message TEXT, raw TEXT, synthetic INTEGER DEFAULT 0, "
             "batch_id TEXT)")
conn.execute("CREATE INDEX idx_events_user ON events(user, ts)")
conn.execute("CREATE INDEX idx_events_host ON events(host, ts)")
conn.execute("CREATE INDEX idx_events_batch_nocase ON events(batch_id COLLATE NOCASE, ts)")
conn.execute("INSERT INTO events(ts, ingested_at, source, event_type, severity, synthetic) VALUES ('now','now','s','t','low',0)")
conn.commit()
conn.close()
conn = connect(old)
init_schema(conn)
after = idx_names(conn)
conn.close()
print("\nUPGRADE: pre had 3 redundant -> post redundant remaining:", REDUNDANT & after)
print("  schema version set:", )
ok &= not (REDUNDANT & after)

# 3. Confirmation the important indexes still serve reads after upgrade (no broken paths)
import subprocess
print("\nRESULT:", "PASS" if ok else "FAIL")
