"""Behaviour aggregation: keep repetitive events out of the database without losing them.

Off unless SIEM_AGGREGATE=1. It applies to web requests, failed logins and firewall denials from real sources.
Every line is parsed and classified first; then, per source, source address, event type and minute:

- the first `budget` events are stored, so rules see what they need (the budget rises with their thresholds);
- beyond that, an event is still stored when it says something new or matters, each kind with its own cap;
- the rest is counted in a behaviour record and appended to data/aggregated/raw-YYYY-MM-DD.jsonl.gz
  before the database commit. If that file cannot be written, everything is stored.

The `behaviour_minutes` counters let detection add back what was not stored (`add_dropped`).
"""

import gzip
import hashlib
import json
import os
from datetime import timedelta
from pathlib import Path

from . import endpoints
from . import process_learning
from . import web_rules
from .crs_detect import EVIDENCE
from .db import iso, now_iso, parse_iso, row_to_dict
from .diagnostics import record_error

TYPES = ("web_request", "web_scan", "web_error", "auth_failure", "fw_deny")
BUDGET = 30        # stored per source, address, type and minute before anything is aggregated
BUDGET_MAX = 1000  # however high a rule's threshold is set
# Stored rows that may still carry a new path, user or port, the budget included.
DISTINCT_CAP = {"web_request": 40, "web_scan": 100, "web_error": 40, "auth_failure": 100, "fw_deny": 100}
# Further rows per minute, by the reason they matter.
CAPS = {"success": 20, "match": 50, "threat": 100, "custom": 200, "crs": 100}
IDLE_SECONDS = 300       # a quiet gap longer than this starts a new behaviour record
MINUTES_KEPT_DAYS = 30
PATH_HASHES = 5000       # distinct paths counted per record; beyond it the count reads "5000+"
TOP = 20
THRESHOLDS = ("threshold", "distinct_users", "failures", "distinct_ports", "distinct_paths", "distinct_values")
_JSON = ("methods", "statuses", "agents", "templates", "params", "paths", "samples", "successes")


def enabled():
    return os.environ.get("SIEM_AGGREGATE", "").strip().lower() in ("1", "true", "yes", "on")


def archive_dir(conn):
    """Beside the database file, or None for a database in memory."""
    path = conn.execute("PRAGMA database_list").fetchone()[2]
    return Path(path).parent / "aggregated" if path else None


def _hash(value):
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _count(counter, key, limit=50):
    if key in counter or len(counter) < limit:
        counter[key] = counter.get(key, 0) + 1


class Screen:
    """Counts and filters one batch. Call `apply` inside the ingest transaction, then `save`."""

    def __init__(self, conn, source, synthetic, crs=None):
        self.conn, self.source, self.aggregated = conn, source or "", 0
        self.crs = crs   # this batch's OWASP matches (crs_detect.Screen)
        self.directory = archive_dir(conn) if enabled() and not synthetic else None
        self.minutes, self.records, self.dropped = {}, {}, []

    def _load_rules(self):
        self.budget, self.matchers = BUDGET, []
        for row in self.conn.execute("SELECT id, params FROM rules WHERE enabled = 1"):
            params = json.loads(row["params"])
            wanted = max([params[k] + 5 for k in THRESHOLDS if isinstance(params.get(k), int)] + [0])
            self.budget = min(max(self.budget, wanted), BUDGET_MAX)
            if row["id"] in web_rules.SINGLE_REQUEST:
                self.matchers.append((row["id"], params))
        self.custom = process_learning._custom_matchers(self.conn)

    def _minute(self, event):
        key = (event.get("src_ip"), event["event_type"], event["ts"][:16])
        if key not in self.minutes:
            row = self.conn.execute(
                "SELECT * FROM behaviour_minutes WHERE source = ? AND src_ip = ? AND event_type = ? AND minute = ?",
                (self.source, *key)).fetchone()
            self.minutes[key] = ({**dict(row), "seen": set(json.loads(row["seen"]))} if row else
                                 {"total": 0, "stored": 0, "failed": 0, "failed_stored": 0, "seen": set()})
        return self.minutes[key]

    def _record(self, event):
        """The behaviour record this event belongs to: one not idle for IDLE_SECONDS, else a new one."""
        key = (event.get("src_ip"), event["event_type"])
        record = self.records.get(key)
        near = iso(parse_iso(event["ts"]) - timedelta(seconds=IDLE_SECONDS))
        far = iso(parse_iso(event["ts"]) + timedelta(seconds=IDLE_SECONDS))
        if record and record["last_seen"] >= near and record["first_seen"] <= far:
            return record
        if record:
            self._write(record)
        row = self.conn.execute(
            "SELECT * FROM behaviours WHERE source = ? AND src_ip = ? AND event_type = ? AND last_seen >= ?"
            " AND first_seen <= ? ORDER BY id DESC LIMIT 1", (self.source, *key, near, far)).fetchone()
        if row:
            record = row_to_dict(row, _JSON)
        else:
            record = {"id": None, "source": self.source, "src_ip": key[0], "event_type": key[1],
                      "host": event.get("host") or endpoints.source_owner(self.conn, self.source),
                      "first_seen": event["ts"], "last_seen": event["ts"],
                      "total": 0, "stored": 0, "failed": 0, "peak_minute": 0, "methods": {}, "statuses": {},
                      "agents": {}, "templates": {}, "params": {}, "paths": [], "samples": [], "successes": []}
        record["path_set"] = set(record["paths"])
        self.records[key] = record
        return record

    def _facts(self, event):
        """(web request or None, the thing that makes this event new, whether it failed)."""
        kind = event["event_type"]
        if kind == "auth_failure":
            return None, f"user:{event.get('user') or ''}", True
        if kind == "fw_deny":
            return None, f"port:{event.get('dest_port')}", True
        web = web_rules.parse(dict(event))
        if not web:
            return None, f"message:{event.get('message') or ''}", event.get("outcome") == "failure"
        return web, f"path:{web['path']}", web["status"] >= 400

    def _reason(self, event, web, key, minute, record):
        """Why to store this event, as the keys to remember for this minute, or None to aggregate it."""
        seen = minute["seen"]
        new = _hash(key)
        if minute["stored"] < self.budget:
            return [new]
        if new not in seen and minute["stored"] < max(self.budget, DISTINCT_CAP[event["event_type"]]):
            return [new]

        def capped(name, cap, value):
            """A tag not used yet, while its kind has room."""
            tag = f"{name}:{_hash(value)}"
            if tag in seen or sum(1 for s in seen if s.startswith(name + ":")) >= cap:
                return None
            return [new, tag]

        keep = None
        if web:
            for rule_id, params in self.matchers:
                if web_rules.MATCHERS[rule_id](web, params):
                    keep = keep or capped(rule_id, CAPS["match"], web["path"])
            if web["status"] < 400 and record["failed"] * 100 >= 80 * record["total"]:
                keep = keep or capped("success", CAPS["success"], web["path"])
        if not keep and self.crs:  # a few requests per category and score, as evidence for its alert
            for category, score in self.crs.keys(event):
                for slot in range(EVIDENCE):
                    value = f"{category}|{score}|{slot}"
                    if f"crs:{_hash(value)}" not in seen:
                        keep = keep or capped("crs", CAPS["crs"], value)
                        break
        if not keep and event.get("threat"):
            keep = capped("threat", CAPS["threat"], key)
        if not keep and self.custom:
            name = process_learning._rule_matching(self.custom, event)
            if name:
                keep = capped("custom", CAPS["custom"], f"{name}|{key}|{minute['total']}")
        return keep

    def _observe(self, record, event, web, failed):
        record["total"] += 1
        record["failed"] += failed
        record["first_seen"] = min(record["first_seen"], event["ts"])
        record["last_seen"] = max(record["last_seen"], event["ts"])
        record["host"] = record["host"] or event.get("host")
        if not web:
            key = event.get("user") if event["event_type"] == "auth_failure" else event.get("dest_port")
            if key is not None:
                self._distinct(record, str(key))
                _count(record["templates"], str(key))
            return
        _count(record["methods"], web["method"])
        _count(record["statuses"], str(web["status"]))
        if web["agent"]:
            _count(record["agents"], web["agent"][:120], 10)
        _count(record["templates"], web_rules.template(web["path"])[:200])
        for name, _ in web_rules.query_pairs(web["path"]):
            _count(record["params"], name[:60])
        self._distinct(record, web["path"])
        if len(record["samples"]) < TOP and web["path"] not in record["samples"]:
            record["samples"].append(web["path"][:200])
        if web["status"] < 400 and len(record["successes"]) < 50:
            line = f"{web['method']} {web['path'][:200]} -> {web['status']}"
            if line not in record["successes"]:
                record["successes"].append(line)

    @staticmethod
    def _distinct(record, value):
        digest = _hash(value)
        if digest not in record["path_set"] and len(record["path_set"]) < PATH_HASHES:
            record["path_set"].add(digest)
            record["paths"].append(digest)

    def apply(self, events):
        """The events to store."""
        if self.directory is None:
            return events
        self._load_rules()
        kept = []
        for event in events:
            if event.get("event_type") not in TYPES or not event.get("src_ip") or not event.get("ts"):
                kept.append(event)
                continue
            web, key, failed = self._facts(event)
            minute, record = self._minute(event), self._record(event)
            remember = self._reason(event, web, key, minute, record)
            self._observe(record, event, web, int(failed))
            minute["total"] += 1
            minute["failed"] += failed
            record["peak_minute"] = max(record["peak_minute"], minute["total"])
            if remember is None:
                self.dropped.append(event)
                continue
            minute["stored"] += 1
            minute["failed_stored"] += failed
            minute["seen"].update(remember)
            record["stored"] += 1
            kept.append(event)
        if self.dropped and not self._archive():
            for event in self.dropped:  # no file, no dropping
                minute = self._minute(event)
                minute["stored"] += 1
                minute["failed_stored"] += self._facts(event)[2]
                self._record(event)["stored"] += 1
            self.dropped = []
            return events
        self.aggregated = len(self.dropped)
        return kept

    def _archive(self):
        """Append the dropped events to today's file, one gzip member per batch. True when it is on disk."""
        now = now_iso()
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = self.directory / f"raw-{now[:10]}.jsonl.gz"
            fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "ab") as raw:
                with gzip.GzipFile(filename="", fileobj=raw, mode="wb") as packed:
                    for event in self.dropped:
                        line = {"ingested_at": now, **{k: v for k, v in event.items() if v is not None}}
                        packed.write(json.dumps(line, sort_keys=True, separators=(",", ":")).encode() + b"\n")
                raw.flush()
                os.fsync(raw.fileno())
        except OSError as exc:
            record_error(self.conn, "aggregation", exc,
                         guidance="The archive of aggregated events could not be written, so every event was "
                                  "stored. Check disk space and permissions of the 'aggregated' folder.")
            return False
        return True

    def _write(self, record):
        data = {k: v for k, v in record.items() if k not in ("id", "path_set")}
        for name in _JSON:
            data[name] = json.dumps(data[name])
        data["updated_at"] = now_iso()
        data["classification"] = classify(record)
        if record["id"] is None:
            columns = ", ".join(data)
            record["id"] = self.conn.execute(
                f"INSERT INTO behaviours({columns}) VALUES ({', '.join('?' for _ in data)})",
                list(data.values())).lastrowid
        else:
            self.conn.execute(f"UPDATE behaviours SET {', '.join(k + ' = ?' for k in data)} WHERE id = ?",
                              [*data.values(), record["id"]])

    def save(self):
        """Write the batch's counters: rows per minute and per behaviour, none per event."""
        if not self.minutes:
            return
        for (ip, kind, minute), m in self.minutes.items():
            self.conn.execute(
                "INSERT OR REPLACE INTO behaviour_minutes(source, src_ip, event_type, minute, total, stored,"
                " failed, failed_stored, seen) VALUES (?,?,?,?,?,?,?,?,?)",
                (self.source, ip, kind, minute, m["total"], m["stored"], int(m["failed"]),
                 int(m["failed_stored"]), json.dumps(sorted(m["seen"]))))
        for record in self.records.values():
            self._write(record)
        cutoff = iso(parse_iso(now_iso()) - timedelta(days=MINUTES_KEPT_DAYS))[:16]
        self.conn.execute("DELETE FROM behaviour_minutes WHERE minute < ?", (cutoff,))


def classify(record):
    """One line naming what the record looks like. Advice for the reader; rules do the detecting."""
    total, distinct = record["total"], len(record["paths"])
    mostly_failed = record["failed"] * 100 >= 80 * total
    if record["event_type"] == "auth_failure":
        return "credential guessing" if total >= 10 else "failed logins"
    if record["event_type"] == "fw_deny":
        return "port sweep" if distinct >= 10 else "denied connections"
    if distinct >= 20 and mostly_failed:
        return "resource enumeration"
    if distinct >= 20 and any("{n}" in t or "{id}" in t or "={v}" in t for t in record["templates"]):
        return "identifier enumeration"
    if record["peak_minute"] >= 600:
        return "request flood"
    return "repeated requests" if total >= 30 else "normal requests"


def add_dropped(conn, events):
    """Mark, on one stored event per source, address, type and minute, how many more were not stored."""
    if not events:
        return
    low = min(e["ts"] for e in events)[:16]
    high = max(e["ts"] for e in events)[:16]
    rows = conn.execute(
        "SELECT source, src_ip, event_type, minute, total - stored AS dropped,"
        " failed - failed_stored AS dropped_failed FROM behaviour_minutes"
        " WHERE minute >= ? AND minute <= ? AND total > stored", (low, high)).fetchall()
    if not rows:
        return
    missing = {(r["source"], r["src_ip"], r["event_type"], r["minute"]): (r["dropped"], r["dropped_failed"])
               for r in rows}
    for event in sorted(events, key=lambda e: e["id"]):
        found = missing.pop((event.get("source"), event.get("src_ip"), event["event_type"], event["ts"][:16]), None)
        if found:
            event["dropped"], event["dropped_failed"] = found


# --- Reading ---------------------------------------------------------------------------------

def public(row):
    record = row_to_dict(row, _JSON)
    distinct = len(record.pop("paths"))
    record["distinct"] = f"{distinct}+" if distinct >= PATH_HASHES else distinct
    record["aggregated"] = record["total"] - record["stored"]
    seconds = (parse_iso(record["last_seen"]) - parse_iso(record["first_seen"])).total_seconds()
    record["rate_per_second"] = round(record["total"] / max(seconds, 1), 1)
    record["peak_per_second"] = round(record["peak_minute"] / 60, 1)
    return record


def list_records(conn, alert_id=None, limit=100):
    """Newest records worth reading: aggregated or repetitive. With `alert_id`, those behind that alert."""
    if alert_id is None:
        rows = conn.execute("SELECT * FROM behaviours WHERE total > stored OR total >= 30"
                            " ORDER BY last_seen DESC, id DESC LIMIT ?", (limit,))
    else:
        rows = conn.execute(
            "SELECT b.* FROM behaviours b WHERE EXISTS (SELECT 1 FROM alert_events ae"
            " JOIN events e ON e.id = ae.event_id WHERE ae.alert_id = ? AND e.source = b.source"
            " AND e.src_ip = b.src_ip AND e.event_type = b.event_type"
            " AND e.ts >= b.first_seen AND e.ts <= b.last_seen) ORDER BY b.id DESC LIMIT ?", (alert_id, limit))
    return [public(r) for r in rows]
