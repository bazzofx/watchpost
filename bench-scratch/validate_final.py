#!/usr/bin/env python3
"""Validation benchmark on the CURRENT committed code (post P1.4 + P2.6).

Reproduces the earlier baseline tests so we can compare:
  1) metrics/dashboard cold vs cached latency at 200k rows (Item 4 expected ~57-108x speedup)
  2) bulk-insert throughput with 17 indexes (Item 6 expected ~1.5x over the 20-index baseline)
"""
import json, os, sys, time, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost.config import Config
from watchpost.db import connect, init_schema, iso, transaction
import importlib.util
_lt = ROOT / "scripts" / "loadtest.py"
_s = importlib.util.spec_from_file_location("lt", _lt)
lt = importlib.util.module_from_spec(_s); _s.loader.exec_module(lt)
from watchpost import server
from watchpost.aggcache import store

PASSWORD = "val-password-1"
scratch = ROOT / "bench-scratch"
scratch.mkdir(exist_ok=True)

def build(path, n, seed):
    events = lt.generate(n, seed)
    con = connect(path); con.isolation_level = None; init_schema(con)
    from datetime import datetime, timezone
    ing = iso(datetime.now(timezone.utc)); batch = 5000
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

def percentile(s, p):
    s = sorted(s); return s[min(len(s)-1, round(p/100*(len(s)-1)))]

# ---- Part 1: read validation (Item 4) ----
def read_validation():
    DB = scratch / "val_read.db"
    for f in [DB, Path(str(DB)+"-wal"), Path(str(DB)+"-shm")]:
        if f.exists(): f.unlink()
    DBH = str(DB)
    config = Config.from_env(db_path=DBH, admin_password=PASSWORD, analyst_password=PASSWORD, rate_limit_enabled=False)
    app = server.App(config)
    build(DBH, 200000, 7)
    def call(fn):
        req = lt.fake_request(app)
        try: fn(req)
        finally: req.conn.close()
    def m(): call(server.metrics)
    def d(): call(server.dashboard)
    # cold metrics (fresh cache), then immediate repeat = cache hit
    store.clear()
    t0=time.perf_counter(); m(); cold_m=(time.perf_counter()-t0)*1000
    t0=time.perf_counter(); m(); hit_m1=(time.perf_counter()-t0)*1000
    t0=time.perf_counter(); m(); hit_m2=(time.perf_counter()-t0)*1000
    # cold dashboard (fresh cache for dashboard key), then repeats
    store.clear()
    t0=time.perf_counter(); d(); cold_d=(time.perf_counter()-t0)*1000
    t0=time.perf_counter(); d(); hit_d1=(time.perf_counter()-t0)*1000
    t0=time.perf_counter(); d(); hit_d2=(time.perf_counter()-t0)*1000
    for f in [DB, Path(DBH+"-wal"), Path(DBH+"-shm")]:
        if f.exists(): f.unlink()
    return dict(cold_metrics=cold_m, cold_dashboard=cold_d,
                cached_metrics=hit_m1, cached_metrics2=hit_m2,
                cached_dashboard=hit_d1, cached_dashboard2=hit_d2)

# ---- Part 2: write validation (Item 6) ----
def write_validation():
    DB = scratch / "val_write.db"
    for f in [DB, Path(str(DB)+"-wal"), Path(str(DB)+"-shm")]:
        if f.exists(): f.unlink()
    c = connect(str(DB)); c.isolation_level = None; init_schema(c)
    from datetime import datetime, timezone
    n = 200000; batch = 5000
    now = iso(datetime.now(timezone.utc))
    cols = ("ts","ingested_at","synthetic","source","host","event_type","outcome","severity","user","src_ip","dest_ip","message","batch_id")
    def one():
        return [now, now, 0, "s", "h", "auth_failure","failure","low", f"u{0:04d}", "10.0.0.1","10.0.0.2", "m", "b"]
    rows = [one() for _ in range(n)]
    # reuse running index count to report
    idxcount = len([r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'")])
    t0=time.perf_counter()
    for i in range(0,n,batch):
        with transaction(c):
            c.executemany(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rows[i:i+batch])
    wall = time.perf_counter()-t0
    c.close()
    for f in [DB, Path(str(DB)+"-wal"), Path(str(DB)+"-shm")]:
        if f.exists(): f.unlink()
    return dict(rows=n, wall_s=round(wall,2), per_s=round(n/wall,0), index_count=idxcount)

r = read_validation()
w = write_validation()
print("=== READ VALIDATION (200k rows) ===")
print(f"  metrics: cold {r['cold_metrics']:.1f}ms -> cached {r['cached_metrics']:.2f}ms / {r['cached_metrics2']:.2f}ms ({(r['cold_metrics']/max(r['cached_metrics'],1e-9)):.0f}x)")
print(f"  dashboard: cold {r['cold_dashboard']:.1f}ms -> cached {r['cached_dashboard']:.2f}ms / {r['cached_dashboard2']:.2f}ms ({(r['cold_dashboard']/max(r['cached_dashboard'],1e-9)):.0f}x)")
print("=== WRITE VALIDATION ===")
print(f"  bulk insert {w['rows']:,} rows batch=5000, {w['index_count']} indexes: {w['per_s']:,.0f} rows/s")
