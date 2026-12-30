#!/usr/bin/env python3
"""Read-path scalability harness: how hot read queries degrade as the events table grows.

The stock scripts/loadtest.py measures read paths at one fixed event count. This harness
tracks the same handler-level read paths (via watchpost.server route handlers, including
the per-request COUNT(*) full scan in queries.page_events) at one chosen event count.

Run: python bench-scratch/scalereads.py --events 200000 --repeat 20
"""

import argparse
import json
import os
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost import server  # noqa: E402
from watchpost.config import Config  # noqa: E402

# scripts/ is not an importable package (no __init__.py); load loadtest.py by path to
# reuse its generate() and fake_request() helpers.
import importlib.util  # noqa: E402
_lt = ROOT / "scripts" / "loadtest.py"
_spec = importlib.util.spec_from_file_location("watchpost_lt", _lt)
lt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lt)

PASSWORD = "scalereads-password-1"


def percentile(samples, pct):
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


def timing(app, pathfn, repeat):
    samples = []
    pathfn(app)  # warm page cache once; not counted
    for _ in range(repeat):
        t0 = time.perf_counter()
        pathfn(app)
        samples.append((time.perf_counter() - t0) * 1000)
    return {"p50_ms": round(percentile(samples, 50), 2), "p95_ms": round(percentile(samples, 95), 2),
            "avg_ms": round(sum(samples) / len(samples), 2)}


def handler_call(app, path):
    """Call a GET route handler in-process (handler + JSON, no HTTP); reuse loadtest.call."""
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


def build(events, seed, db_path):
    config = Config.from_env(db_path=db_path, admin_password=PASSWORD, analyst_password=PASSWORD,
                             rate_limit_enabled=False)
    app = server.App(config)
    generated = lt.generate(events, seed)
    # Ingest in raw batches through the real /api/ingest handler (stores + runs detection
    # per batch), so the read paths see a realistically populated DB.
    for i in range(0, len(generated), 2000):
        body = json.dumps({"source": "scale", "synthetic": True,
                           "events": generated[i:i + 2000]}).encode()
        rq = lt.fake_request(app, body=body)
        try:
            server.ingest_json(rq)
        finally:
            rq.conn.close()
    req = lt.fake_request(app)
    try:
        stored = req.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        req.conn.close()
    return app, stored


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--json", action="store_true")
    p.add_argument("--events", type=int, default=200000)
    p.add_argument("--repeat", type=int, default=20)
    p.add_argument("--db", default=None)
    args = p.parse_args(argv)
    scratch = Path(__file__).resolve().parent
    db = Path(args.db) if args.db else scratch / "scalereads.db"
    for f in [db, Path(str(db) + "-wal"), Path(str(db) + "-shm")]:
        if f.exists():
            f.unlink()

    report = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "target": args.events, "repeat": args.repeat}
    t0 = time.perf_counter()
    app, stored = build(args.events, 7, str(db))
    report["build_s"] = round(time.perf_counter() - t0, 2)
    report["events_stored"] = stored

    req = lt.fake_request(app)
    try:
        user = req.conn.execute("SELECT user FROM events WHERE user LIKE 'user%' GROUP BY user"
                                " ORDER BY COUNT(*) DESC LIMIT 1").fetchone()[0]
        ip = req.conn.execute("SELECT src_ip FROM events WHERE src_ip LIKE '10.%' GROUP BY src_ip"
                              " ORDER BY COUNT(*) DESC LIMIT 1").fetchone()[0]
    finally:
        req.conn.close()
    q = urllib.parse.quote
    paths = {
        "events_no_filter": "/api/events",
        "events_user_eq": f"/api/events?user={q(user)}",
        "events_message_text": "/api/events?q=dashboard",
        "events_deep_offset_9000": "/api/events?offset=9000&limit=100",
        "hunt_user_type": f"/api/hunt?q={q(f'user:{user} event_type:auth_failure')}",
        "alerts_list": "/api/alerts",
        "dashboard": "/api/dashboard",
        "metrics": "/api/metrics",
        "entities_list": "/api/entities",
    }
    for label, path in paths.items():
        report[label] = timing(app, lambda a, p=path: handler_call(a, p), args.repeat)
    print(json.dumps(report, indent=2) if args.json else json.dumps(report, indent=2))


if __name__ == "__main__":
    sys.exit(main())
