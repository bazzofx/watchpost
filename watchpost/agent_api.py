"""The Watchpost side of the agentic SOC, a separate program (watchpost-agent).

The agent reads events with an API token and writes only here: its findings and the status of its runs.
It has no other way to change anything. Findings keep a copy of their evidence, because events can be
deleted (retention, endpoint removal). They are not alerts and take no part in correlation or incidents.
"""

import json
import re

from . import agent_memory, endpoints
from .db import audit, now_iso, transaction
from .diagnostics import redact_cut
from .queries import EVENT_FIELDS, TELEMETRY_COLUMNS
from .normalize import SEVERITIES

FEED_LIMIT = 2000
LIST_LIMIT = 200
RUNS_KEPT = 500
EVIDENCE_LIMIT = 60
TEXT_LIMIT = 4000
STATUSES = ("open", "dismissed", "resolved", "normal")
CLOSED_LIMIT = 500
KINDS = ("telemetry", "alert")
DETECTORS = ("service_shell", "suspicious_command", "rare_program", "login_then_change",
             "persistence_change", "exec_then_egress")

DEFAULTS = {
    "enabled": True, "telemetry_enabled": True, "alerts_enabled": False,
    "interval_minutes": 5, "lookback_minutes": 30, "fast_poll_seconds": 30,
    "score_threshold": 50,
    "detectors": {name: True for name in DETECTORS},
    "suppressions": [],
    "exceptions": {"ips": [], "programs": [], "commands": []},
    "alert_rules": [], "alert_min_severity": "high",
    "llm_enabled": True, "model": "qwen3.5:latest",
    "window_review": False, "include_synthetic": False,
}
_RANGES = {"interval_minutes": (1, 1440), "lookback_minutes": (5, 1440), "fast_poll_seconds": (10, 600),
           "score_threshold": (1, 100)}
EXCEPTION_LIMIT = 200
# Internal ranges may be named whole (10.0.0.0/8); public ones are bounded as endpoint exceptions are.
_WIDEST_PRIVATE = {4: 8, 6: 7}
_WILDCARD_IP = re.compile(r"\d{1,3}(\.(\d{1,3}|\*)){0,3}\Z")
_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_FINGERPRINT_RE = re.compile(r"[a-z0-9_:-]{8,80}\Z")
_EVENT_COLUMNS = tuple(c.strip() for c in EVENT_FIELDS.split(",")) + TELEMETRY_COLUMNS
_JSON_FIELDS = ("detectors", "reasons", "evidence", "event_ids", "alert_ids", "alternatives", "next_steps",
                "subjects", "memory")


class AgentApiError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _int(value, name, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise AgentApiError(f"{name} must be an integer from {low} to {high}")
    return value


def _strings(value, name, count, length):
    if not isinstance(value, list) or len(value) > count or any(
            not isinstance(v, str) or len(v) > length for v in value):
        raise AgentApiError(f"{name} must be a list of at most {count} texts of at most {length} characters")
    return value


def _text(value, name, limit=TEXT_LIMIT, required=False):
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()):
        raise AgentApiError(f"{name} must be text")
    return redact_cut(value, limit)


# Events ----------------------------------------------------------------------------------------

def event_feed(conn, after_id, limit, synthetic):
    """Events stored after `after_id`, oldest stored first. `latest_id` lets the agent notice a new database."""
    where = "id > ?" if synthetic else "id > ? AND synthetic = 0"
    rows = conn.execute(f"SELECT {', '.join(_EVENT_COLUMNS)} FROM events WHERE {where} ORDER BY id LIMIT ?",
                        (after_id, limit + 1)).fetchall()
    latest = conn.execute("SELECT MAX(id) FROM events").fetchone()[0] or 0
    return {"events": [dict(r) for r in rows[:limit]], "more": len(rows) > limit, "latest_id": latest}


def alerted(conn, data):
    """Which of these events an alert already holds, whatever its status, so the agent does not repeat it."""
    ids = data.get("event_ids")
    if not isinstance(ids, list) or len(ids) > FEED_LIMIT:
        raise AgentApiError(f"event_ids must be a list of at most {FEED_LIMIT} ids")
    ids = sorted({_int(v, "event_ids", 1, 2**63 - 1) for v in ids})
    rows = []
    for start in range(0, len(ids), 500):
        part = ids[start:start + 500]
        rows += conn.execute("SELECT alert_id, event_id FROM alert_events WHERE event_id IN"
                             f" ({','.join('?' for _ in part)})", part).fetchall()
    return {"event_ids": sorted({r["event_id"] for r in rows}), "alert_ids": sorted({r["alert_id"] for r in rows})}


# Settings --------------------------------------------------------------------------------------

def get_settings(conn):
    row = conn.execute("SELECT value, run_now_at, updated_at, updated_by FROM agent_settings WHERE id = 1").fetchone()
    stored = json.loads(row["value"]) if row else {}
    settings = {**DEFAULTS, **{k: v for k, v in stored.items() if k in DEFAULTS}}
    settings["detectors"] = {name: settings["detectors"].get(name, True) for name in DETECTORS}
    return {"settings": settings, "run_now_at": row["run_now_at"] if row else None,
            "updated_at": row["updated_at"] if row else None, "updated_by": row["updated_by"] if row else None}


def agent_config(conn):
    """The settings the agent reads, with the Connections Whitelist entries in force now."""
    config = get_settings(conn)
    config["settings"]["whitelist"] = [
        {"host": r["host"], "rule_id": r["rule_id"], "conditions": json.loads(r["conditions"])}
        for r in conn.execute("SELECT host, rule_id, conditions FROM endpoint_exceptions WHERE revoked_at IS NULL"
                              " AND (expires_at IS NULL OR expires_at > ?) ORDER BY id", (now_iso(),))]
    config["settings"]["closed"] = closed_findings(conn)
    config["settings"]["memories"] = agent_memory.active(conn)
    config["settings"]["alert_verdicts"] = agent_memory.alert_verdicts(conn)
    from . import agent_remarks   # here: it imports this module
    config["settings"]["remarks"] = agent_remarks.active(conn)
    return config


def closed_findings(conn):
    """{fingerprint: newest event id} of findings a person closed: the model is not asked about these again."""
    rows = conn.execute("SELECT fingerprint, event_ids FROM agent_findings WHERE status != 'open'"
                        " ORDER BY updated_at DESC, id DESC LIMIT ?", (CLOSED_LIMIT,))
    return {r["fingerprint"]: max(json.loads(r["event_ids"]), default=0) for r in rows}


def _exception_ip(value):
    if "*" in value:
        parts = value.split(".")
        if not _WILDCARD_IP.match(value) or (len(parts) < 4 and parts[-1] != "*") \
                or any(p != "*" and int(p) > 255 for p in parts):
            raise AgentApiError(f"not an address pattern: {value[:64]} (use one such as 192.168.8.* or 10.*)")
        return value
    net = endpoints._network(value)
    if net is None:
        raise AgentApiError(f"not an address or network: {value[:64]}")
    widest = (_WIDEST_PRIVATE if net.is_private else endpoints.WIDEST)[net.version]
    if net.prefixlen < widest:
        raise AgentApiError(f"{value[:64]} is too wide: /{widest} is the widest allowed")
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def _exceptions(value):
    kinds = DEFAULTS["exceptions"]
    if not isinstance(value, dict) or set(value) - set(kinds):
        raise AgentApiError(f"exceptions must be an object with any of {', '.join(kinds)}")
    out = {}
    for kind in kinds:
        lines = _strings(value.get(kind, []), f"exceptions.{kind}", EXCEPTION_LIMIT, 1000)
        lines = list(dict.fromkeys(s.strip() for s in lines if s.strip()))
        if kind == "ips":
            lines = [_exception_ip(s) for s in lines]
        else:
            for line in lines:
                # A pattern that is nearly all wildcard would hide everything.
                if len(re.sub(r"[*\s/.\-]", "", line)) < 2:
                    raise AgentApiError(f"{line[:64]} is too wide: name part of the {kind[:-1]}")
        out[kind] = lines
    return out


def _check_setting(key, value):
    if key not in DEFAULTS:
        raise AgentApiError(f"unknown setting: {str(key)[:64]}")
    if key in _RANGES:
        return _int(value, key, *_RANGES[key])
    if key == "detectors":
        if not isinstance(value, dict) or any(k not in DETECTORS or not isinstance(v, bool) for k, v in value.items()):
            raise AgentApiError(f"detectors must map {', '.join(DETECTORS)} to true or false")
    elif key == "suppressions":
        return [s.strip() for s in _strings(value, key, 100, 200) if s.strip()]
    elif key == "exceptions":
        return _exceptions(value)
    elif key == "alert_rules":
        return _strings(value, key, 200, 100)
    elif key == "alert_min_severity":
        if value not in SEVERITIES:
            raise AgentApiError(f"alert_min_severity must be one of {', '.join(SEVERITIES)}")
    elif key == "model":
        if not isinstance(value, str) or not _MODEL_RE.match(value):
            raise AgentApiError("model must be an Ollama model name")
    elif not isinstance(value, bool):
        raise AgentApiError(f"{key} must be true or false")
    return value


def update_settings(conn, changes, actor):
    if not changes:
        raise AgentApiError("no settings to change")
    checked = {key: _check_setting(key, value) for key, value in changes.items()}
    with transaction(conn):
        current = get_settings(conn)["settings"]
        if "detectors" in checked:
            checked["detectors"] = {**current["detectors"], **checked["detectors"]}
        current.update(checked)
        conn.execute(
            "INSERT INTO agent_settings(id, value, updated_at, updated_by) VALUES (1, ?, ?, ?)"
            " ON CONFLICT(id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at,"
            " updated_by = excluded.updated_by", (json.dumps(current), now_iso(), actor))
        audit(conn, actor, "agent_settings_changed", "agent", checked)
    return get_settings(conn)


def request_run(conn, actor):
    now = now_iso()
    with transaction(conn):
        conn.execute(
            "INSERT INTO agent_settings(id, value, run_now_at, updated_at, updated_by) VALUES (1, '{}', ?, ?, ?)"
            " ON CONFLICT(id) DO UPDATE SET run_now_at = excluded.run_now_at", (now, now, actor))
        audit(conn, actor, "agent_run_requested", "agent")
    return {"run_now_at": now}


# Findings --------------------------------------------------------------------------------------

def _evidence(value):
    if not isinstance(value, list) or len(value) > EVIDENCE_LIMIT or any(not isinstance(e, dict) for e in value):
        raise AgentApiError(f"evidence must be a list of at most {EVIDENCE_LIMIT} events")
    kept = []
    for event in value:
        row = {}
        for key in _EVENT_COLUMNS:
            item = event.get(key)
            if isinstance(item, str):
                row[key] = redact_cut(item, 2000)
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                row[key] = item
        kept.append(row)
    return kept


def _ids(value, name):
    if not isinstance(value, list) or len(value) > 500:
        raise AgentApiError(f"{name} must be a list of at most 500 ids")
    return sorted({_int(v, name, 1, 2**63 - 1) for v in value})


def _finding_values(data):
    fingerprint = data.get("fingerprint")
    if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.match(fingerprint):
        raise AgentApiError("fingerprint must be 8-80 characters: a-z 0-9 _ : -")
    if data.get("kind") not in KINDS:
        raise AgentApiError("kind must be telemetry or alert")
    if data.get("severity") not in SEVERITIES:
        raise AgentApiError(f"severity must be one of {', '.join(SEVERITIES)}")
    confidence = data.get("confidence", 0)
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
        raise AgentApiError("confidence must be a number from 0 to 1")
    detectors = data.get("detectors") or []
    return {
        "fingerprint": fingerprint, "kind": data["kind"], "severity": data["severity"],
        "confidence": float(confidence),
        "host": _text(data.get("host"), "host", 255),
        "title": _text(data.get("title"), "title", 200, required=True),
        "summary": _text(data.get("summary"), "summary"),
        "hypothesis": _text(data.get("hypothesis"), "hypothesis"),
        "analysed": int(data.get("analysed") is True),
        "needs_review": int(data.get("needs_review") is not False),
        "detectors": _strings(detectors, "detectors", 20, 64),
        "reasons": [redact_cut(s, 500) for s in _strings(data.get("reasons") or [], "reasons", 40, 2000)],
        "alternatives": [redact_cut(s, 800) for s in _strings(data.get("alternatives") or [], "alternatives", 10, 2000)],
        "next_steps": [redact_cut(s, 800) for s in _strings(data.get("next_steps") or [], "next_steps", 10, 2000)],
        "evidence": _evidence(data.get("evidence") or []),
        "event_ids": _ids(data.get("event_ids") or [], "event_ids"),
        "alert_ids": _ids(data.get("alert_ids") or [], "alert_ids"),
        "subjects": agent_memory.subjects(data.get("subjects")),
        "memory": _ids(data.get("memory") or [], "memory"),
        "model": _text(data.get("model"), "model", 128),
        "prompt_tokens": _int(data.get("prompt_tokens", 0), "prompt_tokens", 0, 10**9),
        "output_tokens": _int(data.get("output_tokens", 0), "output_tokens", 0, 10**9),
        "latency_ms": _int(data.get("latency_ms", 0), "latency_ms", 0, 10**9),
        "first_seen": _text(data.get("first_seen"), "first_seen", 40, required=True),
        "last_seen": _text(data.get("last_seen"), "last_seen", 40, required=True),
    }


def save_finding(conn, data):
    """Create the finding, or update the one with the same fingerprint.

    The operator's status is kept until the finding gains events, which opens it again. What is marked normal is
    dropped by the agent before it gets here, so anything new on such a finding was not covered by that.
    """
    values = _finding_values(data)
    if not values["subjects"]:
        values["subjects"] = agent_memory.subjects_from_evidence(values["detectors"], values["evidence"])
    stored = {k: json.dumps(v) if k in _JSON_FIELDS else v for k, v in values.items()}
    stored["unanalysable"] = 0   # posted with its events, so the model can be asked
    now = now_iso()
    with transaction(conn):
        old = conn.execute("SELECT id, status, event_ids, alert_ids FROM agent_findings WHERE fingerprint = ?",
                           (values["fingerprint"],)).fetchone()
        if old is None:
            columns = [*stored, "created_at", "updated_at"]
            cursor = conn.execute(
                f"INSERT INTO agent_findings({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
                [*stored.values(), now, now])
            return {"id": cursor.lastrowid, "created": True, "status": "open"}
        new_events = set(values["event_ids"]) - set(json.loads(old["event_ids"]))
        status = "open" if new_events else old["status"]
        stored["alert_ids"] = json.dumps(sorted(set(values["alert_ids"]) | set(json.loads(old["alert_ids"]))))
        conn.execute(f"UPDATE agent_findings SET {', '.join(f'{k} = ?' for k in stored)}, status = ?, updated_at = ?"
                     " WHERE id = ?", [*stored.values(), status, now, old["id"]])
        if status == "open" and old["status"] != "open":
            # It came back: the old verdict does not cover the new events. What was learned stays.
            conn.execute("UPDATE agent_findings SET disposition = NULL, disposition_reason = NULL,"
                         " disposition_at = NULL WHERE id = ?", (old["id"],))
    return {"id": old["id"], "created": False, "status": status}


def set_unanalysable(conn, data):
    """The agent has no events left for this finding. Only marks one that is already here."""
    fingerprint = data.get("fingerprint")
    if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.match(fingerprint):
        raise AgentApiError("fingerprint must be 8-80 characters: a-z 0-9 _ : -")
    with transaction(conn):
        changed = conn.execute("UPDATE agent_findings SET unanalysable = 1, updated_at = ?"
                               " WHERE fingerprint = ? AND analysed = 0", (now_iso(), fingerprint)).rowcount
    return {"marked": bool(changed)}


def queue_report(data):
    """What the agent says about its queue, checked."""
    return {"waiting": _int(data.get("waiting"), "waiting", 0, 10**6),
            "next_seconds": _int(data.get("next_seconds"), "next_seconds", 0, 86400),
            "analysing": data.get("analysing") is True}


def set_status(conn, finding_id, status, actor):
    if status not in STATUSES or status == "normal":   # normal needs what to recognise: its own route
        raise AgentApiError("status must be one of open, dismissed, resolved")
    with transaction(conn):
        changed = conn.execute("UPDATE agent_findings SET status = ?, status_by = ?, updated_at = ? WHERE id = ?",
                               (status, actor, now_iso(), finding_id)).rowcount
        if not changed:
            raise AgentApiError("finding not found", 404)
        if status == "open":
            agent_memory.reopened(conn, finding_id, actor)
        audit(conn, actor, "agent_finding_status", str(finding_id), {"status": status})
    return {"id": finding_id, "status": status}


def status_of(conn):
    """What the console's Agent banner shows: whether the agent is on and how its last run ended."""
    settings = get_settings(conn)["settings"]
    row = conn.execute("SELECT status, error, finished_at, (julianday('now') - julianday(finished_at)) * 86400"
                       " AS age_seconds FROM agent_runs ORDER BY id DESC LIMIT 1").fetchone()
    return {"enabled": settings["enabled"], "interval_minutes": settings["interval_minutes"],
            "last_run": dict(row) if row else None}


def list_findings(conn, status=None):
    if status and status not in STATUSES:
        raise AgentApiError(f"status must be one of {', '.join(STATUSES)}")
    # Unless alert investigation is on, what has an alert is shown on the Alerts page only. Nothing is deleted.
    shown = "1" if get_settings(conn)["settings"]["alerts_enabled"] else "kind != 'alert' AND alert_ids = '[]'"
    where, args = f"WHERE {shown}", []
    if status:
        where, args = f"{where} AND status = ?", [status]
    else:
        where += " AND status != 'dismissed'"   # dismissed is off the page until it happens again
    total = conn.execute(f"SELECT COUNT(*) FROM agent_findings {where}", args).fetchone()[0]
    findings = []
    for row in conn.execute(f"SELECT * FROM agent_findings {where} ORDER BY updated_at DESC, id DESC LIMIT ?",
                            [*args, LIST_LIMIT]):
        item = dict(row)
        for key in _JSON_FIELDS:
            item[key] = json.loads(item[key] or "[]")
        if item["memory"]:
            marks = ",".join("?" for _ in item["memory"])
            item["memory"] = [dict(r) for r in conn.execute(
                f"SELECT id, verdict, reason, created_by, created_at FROM agent_memories WHERE id IN ({marks})",
                item["memory"])]
        findings.append(item)
    counts = dict(conn.execute(f"SELECT status, COUNT(*) FROM agent_findings WHERE {shown} GROUP BY status").fetchall())
    runs = [dict(r) for r in conn.execute("SELECT * FROM agent_runs ORDER BY id DESC LIMIT 10")]
    day = conn.execute("SELECT COALESCE(SUM(model_calls), 0) AS calls, COALESCE(SUM(tokens), 0) AS tokens"
                       " FROM agent_runs WHERE finished_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 day')"
                       ).fetchone()
    return {"findings": findings, "omitted": total - len(findings), "counts": counts, "runs": runs,
            "usage_24h": dict(day), "status": status_of(conn),
            "scorecard": agent_memory.scorecard(conn)}


# Runs ------------------------------------------------------------------------------------------

def save_run(conn, data):
    if data.get("status") not in ("ok", "error", "partial"):
        raise AgentApiError("status must be ok, partial or error")
    numbers = [_int(data.get(k, 0), k, 0, 2**63 - 1) for k in
               ("events_pulled", "candidates", "model_calls", "tokens", "findings", "cursor", "lag_seconds")]
    with transaction(conn):
        conn.execute(
            "INSERT INTO agent_runs(started_at, finished_at, status, events_pulled, candidates, model_calls, tokens,"
            " findings, cursor, lag_seconds, error) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (_text(data.get("started_at"), "started_at", 40, required=True), now_iso(), data["status"], *numbers,
             _text(data.get("error"), "error", 1000)))
        agent_memory.save_activity(conn, data.get("activity"))
        agent_memory.count_hits(conn, data.get("memory_hits"))
        conn.execute("DELETE FROM agent_runs WHERE id <= (SELECT MAX(id) FROM agent_runs) - ?", (RUNS_KEPT,))
    return {"saved": True}
