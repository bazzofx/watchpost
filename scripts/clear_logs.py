"""Clear the collected logs from a Watchpost database and keep its configuration.

    python watchpost_clear_logs.py                 show what would be cleared; changes nothing
    python watchpost_clear_logs.py --yes           back up, then clear logs, alerts and incidents
    python watchpost_clear_logs.py --yes --logs-only   the same, but keep alerts and incidents

Stop Watchpost first: --yes refuses to run while its port answers.
Only the tables listed below are emptied. Every other table (users, API tokens, settings, rules, rule
history, change requests, audit log, ...) is compared before and after, and any difference undoes everything.
"""

import argparse
import hashlib
import socket
import sqlite3
import sys
from contextlib import closing
from datetime import datetime
from pathlib import Path

LOGS = ["events", "ingest_batches", "detection_runs", "alert_events", "error_log", "process_patterns",
        "suppression_stats", "trained_pool_stats",
        "crs_matches", "crs_counts"]
ALERTS = ["alerts", "alert_notes", "alert_activity", "alert_group_keys", "incidents", "incident_alerts",
          "playbook_runs", "playbook_steps", "playbook_outbox",
          "agent_findings", "agent_runs"]


def tables(conn):
    return [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]


def count(conn, table):
    return conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]


def fingerprint(conn, table):
    digest = hashlib.sha256()
    for row in sorted(map(repr, conn.execute(f'SELECT * FROM "{table}"'))):
        digest.update(row.encode())
    return digest.hexdigest()


def port_open(port):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--app", type=Path, default=Path("C:/_web_apps_2025/watchpost"), help="Watchpost folder")
    p.add_argument("--db", type=Path, help="database file (default: <app>/data/watchpost.db)")
    p.add_argument("--port", type=int, default=8080, help="port that shows Watchpost is running; 0 skips the check")
    p.add_argument("--logs-only", action="store_true", help="keep alerts and incidents")
    p.add_argument("--yes", action="store_true", help="really clear")
    args = p.parse_args()

    path = (args.db or args.app / "data" / "watchpost.db").resolve()
    if not path.is_file():
        sys.exit(f"No database at {path}")
    wanted = LOGS if args.logs_only else LOGS + ALERTS

    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as conn:
        names = tables(conn)
        clear = [t for t in names if t in wanted]
        keep = [t for t in names if t not in wanted]
        print(f"Database: {path}\n\nCLEAR")
        for t in clear:
            print(f"  {t:28}{count(conn, t):>9}")
        print("\nKEEP")
        for t in keep:
            print(f"  {t:28}{count(conn, t):>9}")
    if not args.yes:
        print("\nNothing was changed. Add --yes to clear.")
        return

    if args.port and port_open(args.port):
        sys.exit(f"\nPort {args.port} answers, so Watchpost is still running. Stop it (Ctrl+C), then run this again."
                 " Nothing was changed.")

    sys.path.insert(0, str(args.app))
    from watchpost.db import audit

    backup = path.with_name(f"{path.stem}-before-clear-{datetime.now():%Y%m%d-%H%M%S}.db")
    # isolation_level=None: this script opens and ends the transaction itself.
    with closing(sqlite3.connect(path, isolation_level=None, timeout=10)) as conn:
        with closing(sqlite3.connect(backup)) as copy:
            conn.backup(copy)
            if copy.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                sys.exit(f"The backup {backup} failed its check. Nothing was cleared.")
        print(f"\nBackup: {backup}")

        conn.execute("BEGIN IMMEDIATE")
        try:
            before = {t: fingerprint(conn, t) for t in keep}
            removed = {}
            for t in clear:
                removed[t] = count(conn, t)
                conn.execute(f'DELETE FROM "{t}"')
            changed = [t for t in keep if fingerprint(conn, t) != before[t]]
            left = [t for t in clear if count(conn, t)]
            if changed or left:
                raise RuntimeError(f"unexpected result: changed {changed}, not empty {left}")
            audit(conn, "local-script", "logs_cleared", None, removed)
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            print("Failed. Nothing was cleared.")
            raise
        try:
            conn.execute("VACUUM")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError as exc:  # another connection is busy; the rows are already gone
            print(f"The file was not shrunk: {exc}")
    print(f"Cleared {sum(removed.values())} rows; {len(keep)} other tables unchanged, plus one new audit log entry.")
    print(f"File size: {backup.stat().st_size:,} -> {path.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
