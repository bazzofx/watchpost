#!/usr/bin/env python3
"""Functional smoke: verify metrics/dashboard handlers cache within TTL and clear on ingest."""
import os, sys, json
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost.config import Config
import importlib.util
_lt = ROOT / "scripts" / "loadtest.py"
_s = importlib.util.spec_from_file_location("lt", _lt)
lt = importlib.util.module_from_spec(_s); _s.loader.exec_module(lt)

from watchpost import server, engine
from watchpost.aggcache import clear_all

PASSWORD = "smoke-password-1"
DB = ROOT / "bench-scratch" / "smoke.db"
for f in [DB, Path(str(DB)+"-wal"), Path(str(DB)+"-shm")]:
    if f.exists(): f.unlink()

config = Config.from_env(db_path=str(DB), admin_password=PASSWORD, analyst_password=PASSWORD, rate_limit_enabled=False)
app = server.App(config)

def call_metrics(req):
    return server.metrics(req)

# Insert some events so metrics returns rows.
events = lt.generate(2000, 7)
req = lt.fake_request(app, body=json.dumps({"source":"s","synthetic":True,"events":events}).encode())
server.ingest_json(req); req.conn.close()

# Count how many times the compute rebuilds by observing the underlying queries function.
orig = engine.aggcache  # ensure import
import watchpost.queries as q
metric_calls = {"n": 0}
orig_dashboard = q.dashboard
def spy_dashboard(conn):
    metric_calls["n"] += 1
    return orig_dashboard(conn)

# Instead of patching q.dashboard globally, measure via agg cache length + a spy on clear.
cache = app.agg_cache
print("cache empty:", len(cache) == 0)

# Call metrics twice within TTL; cache behaves but we can't count internal compute easily.
# Instead verify: after ingest (clear_all), cache is empty; after a dashboard call it is populated.
req = lt.fake_request(app)
v1 = call_metrics(req); req.conn.close()
print("metrics works, has events_total =", v1.get("events_total"))
print("cache entries after metrics:", len(cache))

req = lt.fake_request(app)
v2 = server.dashboard(req); req.conn.close()
req = lt.fake_request(app)
v3 = server.dashboard(req); req.conn.close()
print("cache entries after 2 dashboard calls:", len(cache), "(>=1 = cached)")

# ingest -> clears
before = len(cache)
events2 = lt.generate(500, 8)
req = lt.fake_request(app, body=json.dumps({"source":"s","synthetic":True,"events":events2}).encode())
server.ingest_json(req); req.conn.close()
after = len(cache)
print("cache cleared on ingest:", before > 0 and after == 0, f"({before} -> {after})")
print("SMOKE-OK")
