"""The agent's notebook: things too weak to be findings that it thinks a person should still glance at.

The agent posts them; a person says Worry (it becomes a finding), Normal (it is remembered and not raised
again) or Ignore. A note keeps the answer when the agent sends it again.
"""

import json
import re

from . import agent_api, agent_memory
from .db import audit, now_iso, transaction
from .diagnostics import redact_cut

KINDS = ("weak_lead", "review", "new_log")
ACTIONS = {"worry": "worry", "normal": "normal", "ignore": "ignored"}
PER_POST = 50
KEPT = 1000
_FINGERPRINT = re.compile(r"[a-z0-9_:\-]{8,80}\Z")


def save(conn, data):
    notes = data.get("observations")
    if not isinstance(notes, list) or len(notes) > PER_POST:
        raise agent_api.AgentApiError(f"observations must be a list of at most {PER_POST}")
    created = 0
    with transaction(conn):
        for note in notes:
            if not isinstance(note, dict) or note.get("kind") not in KINDS \
                    or not isinstance(note.get("fingerprint"), str) or not _FINGERPRINT.match(note["fingerprint"]):
                raise agent_api.AgentApiError(f"each observation needs a fingerprint and a kind of {', '.join(KINDS)}")
            title = redact_cut(str(note.get("title") or ""), 200)
            if not title:
                raise agent_api.AgentApiError("each observation needs a title")
            values = (str(note.get("host") or "")[:255], note["kind"], title,
                      redact_cut(str(note.get("detail") or ""), 1000),
                      json.dumps(agent_memory.subjects(note.get("subjects"))),
                      json.dumps(agent_api._evidence((note.get("evidence") or [])[-10:])), now_iso())
            cursor = conn.execute("UPDATE agent_observations SET host = ?, kind = ?, title = ?, detail = ?,"
                                  " subjects = ?, evidence = ?, updated_at = ?, count = count + 1"
                                  " WHERE fingerprint = ?", (*values, note["fingerprint"]))
            if not cursor.rowcount:
                conn.execute("INSERT INTO agent_observations(host, kind, title, detail, subjects, evidence,"
                             " updated_at, fingerprint, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                             (*values, note["fingerprint"], now_iso()))
                created += 1
        conn.execute("DELETE FROM agent_observations WHERE id <= (SELECT MAX(id) FROM agent_observations) - ?",
                     (KEPT,))
    return {"created": created}


def listing(conn, status="open"):
    where, args = ("WHERE status = ?", [status]) if status in ("open", "worry", "normal", "ignored") else ("", [])
    rows = []
    for row in conn.execute(f"SELECT * FROM agent_observations {where} ORDER BY updated_at DESC, id DESC LIMIT 200",
                            args):
        item = dict(row)
        item["subjects"], item["evidence"] = json.loads(item["subjects"]), json.loads(item["evidence"])
        rows.append(item)
    open_count = conn.execute("SELECT COUNT(*) FROM agent_observations WHERE status = 'open'").fetchone()[0]
    return {"observations": rows, "open": open_count}


def _finding(note):
    evidence = json.loads(note["evidence"])
    subjects = json.loads(note["subjects"])
    stamps = [e["ts"] for e in evidence if e.get("ts")] or [note["created_at"]]
    return {"fingerprint": f"note:{note['id']:08d}", "kind": "telemetry", "host": note["host"],
            "title": note["title"], "summary": note["detail"], "severity": "medium", "confidence": 0,
            "analysed": False, "needs_review": True,
            "detectors": sorted({s["detector"] for s in subjects}) or [note["kind"]],
            "reasons": [note["detail"] or note["title"]], "evidence": evidence, "subjects": subjects,
            "event_ids": [e["id"] for e in evidence if type(e.get("id")) is int], "alert_ids": [],
            "first_seen": min(stamps), "last_seen": max(stamps)}


def act(conn, note_id, data, actor):
    action = data.get("action")
    if action not in ACTIONS:
        raise agent_api.AgentApiError(f"action must be one of {', '.join(ACTIONS)}")
    with transaction(conn):
        note = conn.execute("SELECT * FROM agent_observations WHERE id = ?", (note_id,)).fetchone()
        if note is None:
            raise agent_api.AgentApiError("note not found", 404)
        result = {"id": note_id, "status": ACTIONS[action]}
        if action == "worry":
            result["finding_id"] = agent_api.save_finding(conn, _finding(note))["id"]
        elif action == "normal":
            reason = str(data.get("reason") or "").strip() or "Marked normal from the notebook"
            made = [agent_memory.remember(conn, {**subject, "host": note["host"], "suppress": True}, "benign", reason,
                                          actor, detectors=[subject["detector"]], title=note["title"])
                    for subject in json.loads(note["subjects"])]
            result["memories"] = [m for m in made if m]
        conn.execute("UPDATE agent_observations SET status = ?, status_by = ?, updated_at = ? WHERE id = ?",
                     (ACTIONS[action], actor, now_iso(), note_id))
        audit(conn, actor, "agent_note", str(note_id), {"action": action})
    return result
