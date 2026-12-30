#!/usr/bin/env python3
"""Demonstrate the Item 4 benefit: /api/metrics and /api/dashboard cold vs cached latency
on a large table (the handlers now serve repeat calls from the TTL cache)."""
import json, os, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost.config import Config
import importlib.util
_lt = ROOT / "scripts" / "loadtest.py"
_s = importlib.util.spec_from_file_location("lt", _lt)
lt = importlib.util.module_from_spec(_s); _s.loader.exec_module(lt)
from watchpost import server
from watchpost.aggcache import store

PASSWORD = "bench-password-1"
DB = ROOT / "bench-scratch" / "cachedemo.db"
for f in [DB, Path(str(DB)+"-wal"), Path(str(DB)+"-shm")]:
    if f.exists(): f.unlink()

config = Config.from_env(db_path=str(DB), admin_password=PASSWORD, analyst_password=PASSWORD, rate_limit_enabled=False)
app = server.App(config)
_ = app  # keep

# Fast build a larger table (200k) without detection so reads are the measured cost.
def build(path, n, seed):
    events = lt.generate(n, seed)
    from watchpost.db import connect, init_schema, iso, transaction
    from datetime import datetime, timezone
    con = connect(path); con.isolation_level = None; init_schema(con)
    ing = iso(datetime.now(timezone.utc))
    batch = 5000
    for i in range(0, len(events), batch):
        rows = []
        for e in events[i:i+batch]:
            et = e.get("event_type","other")
            sev = {"auth_failure":"low","user_created":"high","account_lockout":"medium"}.get(et,"info")
            out = e.get("outcome") or ("success" if et in ("auth_success","cloud_api_call") else "unknown")
            rows.append((e["ts"], e.get("source") or "s", e.get("host"), et, out, sev, e.get("user"),
                         e.get("src_ip"), e.get("dest_ip"), e.get("dest_port"), e.get("bytes"),
                         e.get("message"), None, 1, None, ing))
        with transaction(con):
            con.executemany(
                "INSERT INTO events(ts,source,host,event_type,outcome,severity,user,src_ip,dest_ip,"
                "dest_port,bytes,message,raw,synthetic,batch_id,ingested_at)"
                f" VALUES ({','.join('?' for _ in range(16))})", rows)
    con.close()
    return n

build(str(DB), 200000, 7)

def measure(reqf, label):
    # cold (ensure empty cache for this db key)
    store.clear()
    t0 = time.perf_counter(); reqf(); cold = time.perf_counter()-t0
    # warm cache (within TTL)
    t0 = time.perf_counter(); reqf(); hit1 = time.perf_counter()-t0
    t0 = time.perf_counter(); reqf(); hit2 = time.perf_counter()-t0
    print(f"{label:12s} cold={cold*1000:8.1f}ms  cached={hit1*1000:7.2f}ms / {hit2*1000:7.2f}ms  (200k rows)")

def m():
    req = lt.fake_request(app); 
    try: return server.metrics(req)
    finally: req.conn.close()
def d():
    req = lt.fake_request(app)
    try: return server.dashboard(req)
    finally: req.conn.close()

def call_factory(fn):
    def call():
        req = lt.fake_request(app)
        try: fn(req)
        finally: req.conn.close()
    return call

measure(call_factory(server.metrics), "metrics")
measure(call_factory(server.dashboard), "dashboard")
