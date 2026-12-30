#!/usr/bin/env python3
"""Fast read-degradation curve at higher volumes.

Builds events tables via raw bulk INSERT (no detection), then times the same read
handlers as scalereads.py. Lets us map p50 latency vs table size at 100k/250k/500k/
1M without waiting for the detection engine.

Run: python bench-scratch/scale_fast.py --events 400000 --repeat 20
"""

import argparse
import json
import os
import sys
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost import server  # noqa: E402
from watchpost.config import Config  # noqa: E402
from watchpost.db import connect, init_schema, iso, row_to_dict, transaction  # noqa: E402

import importlib.util  # noqa: E402
_lt = ROOT / "scripts" / "loadtest.py"
_spec = importlib.util.spec_from_file_location("watchpost_lt", _lt)
lt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lt)

PASSWORD = "scale-password-1"


def percentile(samples, pct):
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


def timing(app, pathfn, repeat):
    samples = []
    pathfn(app)
    for _ in range(repeat):
        t0 = time.perf_counter()
        pathfn(app)
        samples.append((time.perf_counter() - t0) * 1000)
    return {"p50_ms": round(percentile(samples, 50), 2), "p95_ms": round(percentile(samples, 95), 2),
            "avg_ms": round(sum(samples) / len(samples), 2)}


def handler_call(app, path):
    parsed = urllib.parse.urlparse(path)
    query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
    for method, pattern, fn, _, _ in server.ROUTES:
        match = pattern.match(parsed.path)
        if match and method == "GET":
            break
    else:
        raise SystemExit(f"no GET route for {parsed.path}")
    req = lt.fake_request(app, query)
    try:
        return json.dumps(fn(req, *match.groups()))
    finally:
        req.conn.close()


def build_events(path, n, seed):
    generated = lt.generate(n, seed)
    conn = connect(path)
    conn.isolation_level = None
    init_schema(conn)
    ing = iso(datetime.now(timezone.utc))
    batch = 5000
    for i in range(0, len(generated), batch):
        rows = []
        for e in generated[i:i + batch]:
            et = e.get("event_type", "other")
            sev = {"auth_success": "info", "auth_failure": "low", "user_created": "high",
                   "account_lockout": "medium", "cloud_data_access": "medium"}.get(et, "info")
            severity = e.get("severity") or sev
            outcome = e.get("outcome")
            if outcome is None:
                outcome = "success" if et in ("auth_success", "cloud_api_call",
                                              "user_created", "vpn_login") else "unknown"
            rows.append((e["ts"], e.get("source") or "s", e.get("host"), et,
                         outcome, severity, e.get("user"), e.get("src_ip"), e.get("dest_ip"),
                         e.get("dest_port"), e.get("bytes"), e.get("message"), None, 1, None, ing))
        with transaction(conn):
            conn.executemany(
                f"INSERT INTO events(ts, source, host, event_type, outcome, severity, user, src_ip,"
                f" dest_ip, dest_port, bytes, message, raw, synthetic, batch_id, ingested_at)"
                f" VALUES ({','.join('?' for _ in range(16))})", rows)
    conn.close()
    return n


def run(app, repeat):
    req = lt.fake_request(app)
    try:
        user = req.conn.execute("SELECT user FROM events WHERE user LIKE 'user%' GROUP BY user"
                                " ORDER BY COUNT(*) DESC LIMIT 1").fetchone()[0]
    finally:
        req.conn.close()
    q = urllib.parse.quote
    paths = {
        "events_no_filter": "/api/events",
        "events_user_eq": f"/api/events?user={q(user)}",
        "events_message_text": "/api/events?q=dashboard",
        "hunt_user_type": f"/api/hunt?q={q(f'user:{user} event_type:auth_failure')}",
        "alerts_list": "/api/alerts",
        "dashboard": "/api/dashboard",
        "metrics": "/api/metrics",
    }
    out = {}
    for label, path in paths.items():
        out[label] = timing(app, lambda a, p=path: handler_call(a, p), repeat)
    return out


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--events", type=int, default=400000)
    p.add_argument("--repeat", type=int, default=15)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    scratch = Path(__file__).resolve().parent
    # Unique DB per event count so parallel scale runs never collide on one file.
    db = scratch / f"scale_fast_{args.events}.db"
    for f in [db, Path(str(db) + "-wal"), Path(str(db) + "-shm")]:
        if f.exists():
            f.unlink()
    t0 = time.perf_counter()
    n = build_events(str(db), args.events, 7)
    build_s = time.perf_counter() - t0
    config = Config.from_env(db_path=str(db), admin_password=PASSWORD, analyst_password=PASSWORD,
                             rate_limit_enabled=False)
    app = server.App(config)
    report = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "events": n, "build_s": round(build_s, 2), "repeat": args.repeat}
    report.update(run(app, args.repeat))
    print(json.dumps(report, indent=2) if args.json else json.dumps(report, indent=2))


if __name__ == "__main__":
    sys.exit(main())
