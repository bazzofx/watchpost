"""The agent's own database: its cursor, a rolling copy of recent events, baselines, candidates and audit.

The cursor moves in the same transaction that stores the pulled events, so a crash can repeat a page but
never skip one.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from detectors.common import baseline_keys

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, ingested_at TEXT NOT NULL, host TEXT NOT NULL, pid TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ingested ON events(ingested_at);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host, ts);
CREATE INDEX IF NOT EXISTS idx_events_pid ON events(host, pid, ts);
-- What each host has done before. Kept longer than the events.
CREATE TABLE IF NOT EXISTS seen (
    host TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, first_event_id INTEGER NOT NULL,
    first_seen TEXT NOT NULL, PRIMARY KEY (host, kind, key)
);
CREATE TABLE IF NOT EXISTS hosts (host TEXT PRIMARY KEY, first_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS candidates (
    fingerprint TEXT PRIMARY KEY, host TEXT NOT NULL, status TEXT NOT NULL, needs_post INTEGER NOT NULL,
    attempts INTEGER NOT NULL, next_attempt TEXT NOT NULL, last_seen TEXT NOT NULL, updated TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (alert_id INTEGER PRIMARY KEY, event_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS usage (ts TEXT NOT NULL, calls INTEGER NOT NULL, tokens INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (ts TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
-- What has been logged, counted or noted already, so a lead seen every cycle is told once.
CREATE TABLE IF NOT EXISTS noted (key TEXT PRIMARY KEY, ts TEXT NOT NULL);
"""


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def now():
    return datetime.now(timezone.utc)


def parse(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class State:
    def __init__(self, path):
        self.conn = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA)
        # A job that was running when the agent stopped is picked up again, and a restart gives failed ones
        # another chance.
        self.conn.execute("UPDATE candidates SET status = 'queued', attempts = 0, next_attempt = ''"
                          " WHERE status IN ('investigating', 'failed')")

    def close(self):
        self.conn.close()

    @contextmanager
    def transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    # Cursor and events ---------------------------------------------------------------------

    def get(self, key, default=None):
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return default if row is None else row[0]

    def put(self, key, value):
        self.conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
                          " value = excluded.value", (key, str(value)))

    @property
    def cursor(self):
        return int(self.get("cursor", 0))

    def reset_events(self):
        """Watchpost's database is a different one (cleared or restored): read it from the start."""
        with self.transaction():
            for table in ("events", "seen", "hosts", "alerts"):
                self.conn.execute(f"DELETE FROM {table}")
            self.put("cursor", 0)
            self.log("reset", "Watchpost's newest event id is below the cursor")

    def store_events(self, events):
        with self.transaction():
            for event in events:
                host = event.get("host") or event.get("source") or ""
                self.conn.execute(
                    "INSERT OR REPLACE INTO events(id, ts, ingested_at, host, pid, data) VALUES (?,?,?,?,?,?)",
                    (event["id"], event["ts"], event["ingested_at"], host, event.get("pid"),
                     json.dumps({k: v for k, v in event.items() if v is not None})))
                self.conn.execute("INSERT OR IGNORE INTO hosts(host, first_seen) VALUES (?, ?)",
                                  (host, event["ingested_at"]))
                for kind, key in baseline_keys(event):
                    self.conn.execute("INSERT OR IGNORE INTO seen(host, kind, key, first_event_id, first_seen)"
                                      " VALUES (?,?,?,?,?)", (host, kind, key, event["id"], event["ingested_at"]))
            if events:
                self.put("cursor", max(self.cursor, max(e["id"] for e in events)))

    def _events(self, sql, args):
        rows = self.conn.execute(f"SELECT data FROM events {sql}", args)
        events = [json.loads(r[0]) for r in rows]
        for event in events:
            event.setdefault("host", event.get("source") or "")
        return events

    def window(self, since):
        return self._events("WHERE ingested_at >= ? ORDER BY ts, id", (since,))

    def by_ids(self, ids):
        marks = ",".join("?" for _ in ids)
        return self._events(f"WHERE id IN ({marks}) ORDER BY ts, id", list(ids)) if ids else []

    def around(self, host, start, end, limit=2000):
        return self._events("WHERE host = ? AND ts >= ? AND ts <= ? ORDER BY ts, id LIMIT ?",
                            (host, start, end, limit))

    def parent(self, event):
        """The latest earlier program start with this event's parent PID on the same host, or None.

        Auditd records no start time, so this is an inference: PIDs are reused.
        """
        ppid = event.get("ppid")
        if not ppid or ppid == "0":
            return None
        found = self._events("WHERE host = ? AND pid = ? AND ts <= ? AND id != ? ORDER BY ts DESC, id DESC LIMIT 5",
                             (event["host"], ppid, event["ts"], event["id"]))
        return next((e for e in found if e.get("event_type") == "process_start"), None)

    def first_seen(self, host, kind, key):
        row = self.conn.execute("SELECT first_event_id FROM seen WHERE host = ? AND kind = ? AND key = ?",
                                (host, kind, key)).fetchone()
        return None if row is None else row[0]

    def baseline_ready(self, host, hours=24):
        row = self.conn.execute("SELECT first_seen FROM hosts WHERE host = ?", (host,)).fetchone()
        return row is not None and parse(row[0]) <= now() - timedelta(hours=hours)

    def prune(self, days):
        cut = iso(now() - timedelta(days=days))
        with self.transaction():
            self.conn.execute("DELETE FROM events WHERE ingested_at < ?", (cut,))
            self.conn.execute("DELETE FROM candidates WHERE updated < ? AND needs_post = 0", (cut,))
            self.conn.execute("DELETE FROM usage WHERE ts < ?", (cut,))
            self.conn.execute("DELETE FROM noted WHERE ts < ?", (iso(now() - timedelta(days=90)),))
            self.conn.execute("DELETE FROM audit WHERE ts < ?", (iso(now() - timedelta(days=90)),))

    # Candidates ----------------------------------------------------------------------------

    def _candidates(self, sql, args=()):
        found = []
        for row in self.conn.execute(f"SELECT * FROM candidates {sql}", args):
            item = json.loads(row["data"])
            for key in ("fingerprint", "host", "status", "needs_post", "attempts", "next_attempt", "last_seen"):
                item[key] = row[key]
            found.append(item)
        return found

    def candidates_for(self, host):
        return self._candidates("WHERE host = ? ORDER BY last_seen DESC", (host,))

    def pending(self):
        """Candidates with something left to do: not yet posted, or waiting for analysis."""
        return self._candidates("WHERE needs_post = 1 OR status IN ('queued', 'retry_pending')"
                                " ORDER BY last_seen")

    def save_candidate(self, item):
        data = {k: v for k, v in item.items() if k not in
                ("fingerprint", "host", "status", "needs_post", "attempts", "next_attempt", "last_seen")}
        self.conn.execute(
            "INSERT INTO candidates(fingerprint, host, status, needs_post, attempts, next_attempt, last_seen,"
            " updated, data) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET"
            " status = excluded.status, needs_post = excluded.needs_post, attempts = excluded.attempts,"
            " next_attempt = excluded.next_attempt, last_seen = excluded.last_seen, updated = excluded.updated,"
            " data = excluded.data",
            (item["fingerprint"], item["host"], item["status"], int(item["needs_post"]), item["attempts"],
             item["next_attempt"], item["last_seen"], iso(now()), json.dumps(data)))

    # Alerts, usage, audit ------------------------------------------------------------------

    def alert_count(self, alert_id):
        row = self.conn.execute("SELECT event_count FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        return None if row is None else row[0]

    def mark_alert(self, alert_id, event_count):
        self.conn.execute("INSERT OR REPLACE INTO alerts(alert_id, event_count) VALUES (?, ?)",
                          (alert_id, event_count))

    def spend(self, tokens):
        self.conn.execute("INSERT INTO usage(ts, calls, tokens) VALUES (?, 1, ?)", (iso(now()), tokens))

    def spent(self, hours):
        row = self.conn.execute("SELECT COALESCE(SUM(calls), 0), COALESCE(SUM(tokens), 0) FROM usage WHERE ts >= ?",
                                (iso(now() - timedelta(hours=hours)),)).fetchone()
        return row[0], row[1]

    def noted(self, key):
        return self.conn.execute("SELECT 1 FROM noted WHERE key = ?", (key,)).fetchone() is not None

    def once(self, key):
        """True the first time it is asked about a key."""
        return self.conn.execute("INSERT OR IGNORE INTO noted(key, ts) VALUES (?, ?)",
                                 (key, iso(now()))).rowcount == 1

    def unsent(self, limit=200):
        """(audit lines Watchpost has not had, the marker to store once it has them)."""
        rows = self.conn.execute("SELECT rowid, ts, action, detail FROM audit WHERE rowid > ? ORDER BY rowid LIMIT ?",
                                 (int(self.get("activity_sent", 0)), limit)).fetchall()
        lines = [{"ts": r["ts"], "action": r["action"], "detail": r["detail"]} for r in rows]
        return lines, rows[-1]["rowid"] if rows else None

    def log(self, action, detail=""):
        self.conn.execute("INSERT INTO audit(ts, action, detail) VALUES (?,?,?)",
                          (iso(now()), action, str(detail)[:1000]))
