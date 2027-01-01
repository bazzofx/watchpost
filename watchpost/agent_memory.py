"""What analysts told the agent (watchpost-agent), and what the agent says it did.

A verdict on a finding can leave a memory: a detector, a server and a program, command, file or address. The agent
reads memories with its settings and only signed-in users write them, so log text cannot teach it anything.
A memory labels a finding; with `suppress` it also stops it being raised, until it expires or is removed.
"""

import json
import posixpath
import re
from datetime import timedelta

from .db import audit, iso, now_iso, transaction, utcnow
from .diagnostics import redact_cut
from .queries import DISPOSITIONS, catalog_name

FIELDS = ("program", "command", "file_path", "address")
LIMIT = 500
ACTIVE_LIMIT = 200
ACTIVITY_KEPT = 2000
SUPPRESS_DAYS = 30
_ACTION = re.compile(r"[a-z_]{1,40}\Z")


class MemoryError_(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _text(value, name, limit):
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > limit:
        raise MemoryError_(f"{name} must be text of at most {limit} characters")
    return value.strip()


def subjects(value):
    """What a lead or note is about, as the agent sends it: bounded and redacted."""
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:10]:
        if not isinstance(item, dict):
            continue
        row = {k: redact_cut(item[k], 500) for k in ("detector", *FIELDS) if isinstance(item.get(k), str) and item[k]}
        if row.get("detector") and any(row.get(k) for k in FIELDS) and row not in out:
            out.append(row)
    return out


def subjects_from_evidence(detectors, evidence):
    """For a finding that came without subjects: the last program run and the last outbound destination."""
    run = next((e for e in reversed(evidence) if e.get("exe")), {})
    touched = next((e for e in reversed(evidence) if e.get("file_path")), {})
    out = next((e for e in reversed(evidence) if e.get("operation") == "Outbound Connection"), {})
    row = {"program": run.get("exe") or "", "command": run.get("cmdline") or "",
           "file_path": touched.get("file_path") or "",
           "address": out.get("dest_ip") or ("" if run else next(
               (e.get("src_ip") for e in reversed(evidence) if e.get("src_ip")), ""))}
    return subjects([{"detector": d, **row} for d in detectors if not d.startswith("alert:")])


def _conditions(data):
    values = {k: _text(data.get(k), k, 500) for k in FIELDS}
    for name, value in values.items():
        # A pattern that is nearly all wildcard would hide everything.
        if value and len(re.sub(r"[*\s/.\-]", "", value)) < 2:
            raise MemoryError_(f"{name} is too wide: name part of it")
    return values


def _expiry(data, suppress):
    days = data.get("expires_days")
    if days in (None, ""):
        days = SUPPRESS_DAYS if suppress else 0
    if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 3650:
        raise MemoryError_("expires_days must be a whole number from 0 (never) to 3650")
    return iso(utcnow() + timedelta(days=days)) if days else None


def _insert(conn, values, actor):
    values = {**values, "created_at": now_iso(), "created_by": actor}
    cursor = conn.execute(f"INSERT INTO agent_memories({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})",
                          list(values.values()))
    return cursor.lastrowid


def remember(conn, data, verdict, reason, actor, *, detectors, title, finding_id=None):
    """Store one memory, or return None when there is nothing to match it by."""
    conditions = _conditions(data)
    detectors = [d for d in detectors if not d.startswith("alert:")]
    if not detectors or not any(conditions.values()):
        return None
    suppress = data.get("suppress") is True
    if suppress and verdict == "true_positive":
        raise MemoryError_("a true positive cannot be set to not raise again")
    return _insert(conn, {"verdict": verdict, "reason": redact_cut(reason, 500), "detectors": json.dumps(detectors),
                          "host": _text(data.get("host"), "host", 255), **conditions, "suppress": int(suppress),
                          "title": title[:200], "finding_id": finding_id, "expires_at": _expiry(data, suppress)}, actor)


def _revoke_finding_memories(conn, finding_id, actor):
    conn.execute("UPDATE agent_memories SET revoked_at = ?, revoked_by = ? WHERE finding_id = ? AND revoked_at IS NULL",
                 (now_iso(), actor, finding_id))


def set_verdict(conn, finding_id, data, actor):
    """Close a finding as true positive, false positive or benign, and remember why unless told not to."""
    verdict = catalog_name(data.get("verdict"), DISPOSITIONS)
    if verdict is None:
        raise MemoryError_(f"verdict must be one of {', '.join(DISPOSITIONS)}")
    reason = _text(data.get("reason"), "reason", 500)
    if not reason:
        raise MemoryError_("say why: the reason is what the agent learns")
    with transaction(conn):
        row = conn.execute("SELECT title, host, detectors FROM agent_findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise MemoryError_("finding not found", 404)
        conn.execute("UPDATE agent_findings SET status = ?, status_by = ?, disposition = ?, disposition_reason = ?,"
                     " disposition_at = ?, updated_at = ? WHERE id = ?",
                     ("resolved", actor, verdict, redact_cut(reason, 500), now_iso(), now_iso(), finding_id))
        _revoke_finding_memories(conn, finding_id, actor)
        memory_id = None
        if data.get("remember", True) is True:
            memory_id = remember(conn, data, verdict, reason, actor, detectors=json.loads(row["detectors"]),
                                 title=row["title"], finding_id=finding_id)
        audit(conn, actor, "agent_finding_verdict", str(finding_id), {"verdict": verdict, "memory": memory_id})
    return {"id": finding_id, "status": "resolved", "verdict": verdict, "memory_id": memory_id}


def set_normal(conn, finding_id, data, actor):
    """Normal behaviour: never raise matching activity again. The agent drops it in code, without the model."""
    reason = _text(data.get("reason"), "reason", 500)
    if not reason:
        raise MemoryError_("say why this is normal")
    with transaction(conn):
        row = conn.execute("SELECT title, detectors FROM agent_findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise MemoryError_("finding not found", 404)
        _revoke_finding_memories(conn, finding_id, actor)
        memory_id = remember(conn, {**data, "suppress": True, "expires_days": 0}, "benign", reason, actor,
                             detectors=json.loads(row["detectors"]), title=row["title"], finding_id=finding_id)
        if memory_id is None:
            raise MemoryError_("name a program, command, file or address to recognise it by")
        conn.execute("UPDATE agent_findings SET status = 'normal', status_by = ?, disposition = 'benign',"
                     " disposition_reason = ?, disposition_at = ?, updated_at = ? WHERE id = ?",
                     (actor, redact_cut(reason, 500), now_iso(), now_iso(), finding_id))
        audit(conn, actor, "agent_finding_normal", str(finding_id), {"memory": memory_id})
    return {"id": finding_id, "status": "normal", "memory_id": memory_id}


def reopened(conn, finding_id, actor):
    """A reopened finding has no verdict, and what was learned from it no longer applies."""
    conn.execute("UPDATE agent_findings SET disposition = NULL, disposition_reason = NULL, disposition_at = NULL"
                 " WHERE id = ?", (finding_id,))
    _revoke_finding_memories(conn, finding_id, actor)


def _row(row):
    item = dict(row)
    item["detectors"] = json.loads(item["detectors"])
    item["suppress"] = bool(item["suppress"])
    item["active"] = item["revoked_at"] is None and (item["expires_at"] is None or item["expires_at"] > now_iso())
    return item


def list_memories(conn):
    rows = conn.execute("SELECT * FROM agent_memories WHERE revoked_at IS NULL ORDER BY id DESC LIMIT ?",
                        (LIMIT,)).fetchall()
    return {"memories": [_row(r) for r in rows]}


def change_memory(conn, memory_id, data, actor):
    """Remove a memory, or change its reason, scope, expiry or whether it stops findings."""
    with transaction(conn):
        old = conn.execute("SELECT * FROM agent_memories WHERE id = ? AND revoked_at IS NULL", (memory_id,)).fetchone()
        if old is None:
            raise MemoryError_("memory not found", 404)
        if data.get("revoke") is True:
            conn.execute("UPDATE agent_memories SET revoked_at = ?, revoked_by = ? WHERE id = ?",
                         (now_iso(), actor, memory_id))
        else:
            merged = {**dict(old), "suppress": bool(old["suppress"]), **data}
            conditions = _conditions(merged)
            if not any(conditions.values()):
                raise MemoryError_("a memory needs a program, command, file or address")
            suppress = merged["suppress"] is True
            if suppress and old["verdict"] == "true_positive":
                raise MemoryError_("a true positive cannot be set to not raise again")
            reason = _text(merged.get("reason"), "reason", 500)
            if not reason:
                raise MemoryError_("a memory needs a reason")
            # Turning on "don't raise again" gives it the default expiry unless one was chosen.
            expires = _expiry(data, suppress) if "expires_days" in data or (suppress and not old["suppress"]) \
                else old["expires_at"]
            conn.execute("UPDATE agent_memories SET reason = ?, host = ?, program = ?, command = ?, file_path = ?,"
                         " address = ?, suppress = ?, expires_at = ? WHERE id = ?",
                         (redact_cut(reason, 500), _text(merged.get("host"), "host", 255), *conditions.values(),
                          int(suppress), expires, memory_id))
        audit(conn, actor, "agent_memory_changed", str(memory_id), {k: str(v)[:200] for k, v in data.items()})
    return {"id": memory_id}


# What the agent reads with its settings -------------------------------------------------------

def active(conn):
    rows = conn.execute("SELECT id, verdict, reason, detectors, host, program, command, file_path, address,"
                        " suppress FROM agent_memories WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
                        " ORDER BY id DESC LIMIT ?", (now_iso(), ACTIVE_LIMIT)).fetchall()
    return [{**dict(r), "detectors": json.loads(r["detectors"]), "suppress": bool(r["suppress"])} for r in rows]


def alert_verdicts(conn):
    """How recent alerts were closed, per server, so the model can be told."""
    since = iso(utcnow() - timedelta(days=90))
    rows = conn.execute(
        "SELECT a.rule_id, a.title, a.disposition, e.host FROM alerts a"
        " JOIN alert_events ae ON ae.alert_id = a.id JOIN events e ON e.id = ae.event_id"
        " WHERE a.id IN (SELECT id FROM alerts WHERE disposition IS NOT NULL AND resolved_at >= ? AND synthetic = 0"
        " ORDER BY resolved_at DESC LIMIT 50)"
        " GROUP BY a.id, e.host ORDER BY a.resolved_at DESC LIMIT 100", (since,)).fetchall()
    return [dict(r) for r in rows]


def count_hits(conn, hits):
    """`hits` is {memory id: new matches} from a run report."""
    if not isinstance(hits, dict):
        return
    for key, number in list(hits.items())[:ACTIVE_LIMIT]:
        if str(key).isdigit() and type(number) is int and 0 < number <= 10_000:
            conn.execute("UPDATE agent_memories SET hits = hits + ?, last_hit_at = ? WHERE id = ?",
                         (number, now_iso(), int(key)))


# Activity --------------------------------------------------------------------------------------

def save_activity(conn, lines):
    if not isinstance(lines, list):
        return
    for line in lines[:200]:
        if not isinstance(line, dict) or not isinstance(line.get("action"), str) or not _ACTION.match(line["action"]):
            continue
        conn.execute("INSERT INTO agent_activity(ts, action, detail) VALUES (?,?,?)",
                     (str(line.get("ts") or now_iso())[:40], line["action"],
                      redact_cut(str(line.get("detail") or ""), 500)))
    conn.execute("DELETE FROM agent_activity WHERE id <= (SELECT MAX(id) FROM agent_activity) - ?", (ACTIVITY_KEPT,))


def activity(conn):
    rows = conn.execute("SELECT ts, action, detail FROM agent_activity ORDER BY id DESC LIMIT 200").fetchall()
    return {"activity": [dict(r) for r in rows]}


def scorecard(conn):
    """Per detector: findings, and how the closed ones were judged."""
    scores = {}
    for row in conn.execute("SELECT detectors, disposition FROM agent_findings"):
        for name in json.loads(row["detectors"]):
            name = posixpath.basename(name)
            item = scores.setdefault(name, {"detector": name, "findings": 0, "true_positive": 0,
                                            "false_positive": 0, "benign": 0})
            item["findings"] += 1
            if row["disposition"] in DISPOSITIONS:
                item[row["disposition"]] += 1
    return sorted(scores.values(), key=lambda s: (-s["findings"], s["detector"]))
