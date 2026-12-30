#!/usr/bin/env python3
"""Concurrent full-ingest-path test: N threads call the real /api/ingest handler
simultaneously, so both SQLite write serialization AND the detection lock serialize.
Shows how many device-equivalent concurrent ingest hubs the target can absorb and
whether throughput holds.

Run: python bench-scratch/concurrent_ingest.py --events 60000 --threads 4 --batch 1000
"""

import argparse
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SIEM_PBKDF2_ITERATIONS", "1000")

from watchpost.config import Config  # noqa: E402
import importlib.util  # noqa: E402
_lt = ROOT / "scripts" / "loadtest.py"
_spec = importlib.util.spec_from_file_location("watchpost_lt", _lt)
lt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lt)

PASSWORD = "conc-password-1"


def percentile(samples, pct):
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--events", type=int, default=60000)
    p.add_argument("--threads", type=int, default=4)
    p.add_argument("--batch", type=int, default=1000)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    scratch = Path(__file__).resolve().parent
    db = scratch / f"conc_{args.threads}.db"
    for f in [db, Path(str(db) + "-wal"), Path(str(db) + "-shm")]:
        if f.exists():
            f.unlink()
    config = Config.from_env(db_path=str(db), admin_password=PASSWORD, analyst_password=PASSWORD,
                             rate_limit_enabled=False)
    from watchpost import server
    app = server.App(config)

    events = lt.generate(args.events, 7)
    per = args.events // args.threads
    # Slice by thread, then by batch within each thread.
    batches = []
    for t in range(args.threads):
        slab = events[t * per:(t + 1) * per]
        batches.append([slab[i:i + args.batch] for i in range(0, len(slab), args.batch)])

    results = {}
    results_lock = threading.Lock()
    barrier = threading.Barrier(args.threads)
    def worker(t):
        lat = []
        barrier.wait()
        for batch in batches[t]:
            body = json.dumps({"source": f"conc{t}", "synthetic": True, "events": batch}).encode()
            req = lt.fake_request(app, body=body)
            t0 = time.perf_counter()
            try:
                out = server.ingest_json(req)
                if isinstance(out, dict) and out.get("error"):
                    with results_lock:
                        results["failed"] = results.get("failed", 0) + 1
            except Exception:
                with results_lock:
                    results["failed"] = results.get("failed", 0) + 1
            finally:
                lat.append((time.perf_counter() - t0) * 1000)
                try:
                    req.conn.close()
                except Exception:
                    pass
        results[t] = lat
    threads = [threading.Thread(target=worker, args=(t,)) for t in range(args.threads)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    all_lat = []
    total = 0
    for t in range(args.threads):
        all_lat += results.get(t, [])
        total += sum(len(b) for b in batches[t])
    report = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "threads": args.threads, "events": total, "batch": args.batch,
              "wall_s": round(wall, 3), "events_per_s": round(total / max(wall, 1e-9), 1),
              "req_p50_ms": round(percentile(all_lat, 50), 1),
              "req_p95_ms": round(percentile(all_lat, 95), 1)}
    print(json.dumps(report, indent=2) if args.json else json.dumps(report, indent=2))


if __name__ == "__main__":
    sys.exit(main())
