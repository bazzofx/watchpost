"""Candidates: merging leads into one investigation, the model's bundle, and the finding sent to Watchpost."""

import hashlib
import json
from datetime import timedelta

import skills
from detectors.common import command
from llm import SEVERITIES
from state import iso, now, parse

BUNDLE_CHARS = 16000   # about 5,000 tokens
EVIDENCE_LIMIT = 60
LABELS = {
    "service_shell": "Service process started a shell",
    "suspicious_command": "Suspicious command",
    "rare_program": "New program on host",
    "login_then_change": "Failed logins",
    "persistence_change": "Security or persistence change",
    "exec_then_egress": "New outbound destination after a tool ran",
    "window_review": "Model review of recent activity",
}


def score_severity(score):
    return "critical" if score >= 90 else "high" if score >= 75 else "medium" if score >= 50 else "low"


def fingerprint(*parts):
    return "tel:" + hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:24]


def _new_candidate(host, key, group, first_seen, kind="telemetry"):
    return {"fingerprint": key, "host": host, "status": "completed", "needs_post": False, "attempts": 0,
            "next_attempt": "", "last_seen": first_seen, "first_seen": first_seen, "kind": kind, "group": group,
            "score": 0, "detectors": [], "signatures": [], "reasons": [], "event_ids": [], "alert_ids": [],
            "scores": {}, "analysis": None, "title": ""}


def add(candidate, hit_or_alert, threshold):
    """Fold a lead into a candidate. New *kinds* of evidence ask for analysis; repeats only update it."""
    lead = hit_or_alert
    new_ids = set(lead["event_ids"]) - set(candidate["event_ids"])
    new_signature = lead["signature"] not in candidate["signatures"]
    detector = lead["detector"]
    candidate["scores"][detector] = max(lead["score"], candidate["scores"].get(detector, 0))
    candidate["detectors"] = sorted(candidate["scores"])
    before = candidate["score"]
    candidate["score"] = min(100, max(candidate["scores"].values()) + 10 * (len(candidate["scores"]) - 1))
    candidate["event_ids"] = sorted(set(candidate["event_ids"]) | new_ids)[-500:]
    candidate["first_seen"] = min(candidate["first_seen"], lead["first_seen"])
    candidate["last_seen"] = max(candidate["last_seen"], lead["last_seen"])
    if new_signature:
        candidate["signatures"] = (candidate["signatures"] + [lead["signature"]])[-100:]
        candidate["reasons"] = (candidate["reasons"] + [lead["reason"]])[-20:]
        candidate["status"], candidate["attempts"], candidate["next_attempt"] = "queued", 0, ""
    crossed = before < threshold <= candidate["score"]
    if lead.get("about") and lead["about"] not in candidate.setdefault("subjects", []):
        candidate["subjects"] = (candidate["subjects"] + [lead["about"]])[-10:]
    if lead.get("memory"):
        candidate["memory"] = sorted(set(candidate.get("memory", [])) | set(lead["memory"]))
    if new_ids and candidate.pop("cancelled", False) and candidate["status"] == "completed":
        # Closed before the model answered, and now it happened again.
        candidate["status"], candidate["attempts"], candidate["next_attempt"] = "queued", 0, ""
    if candidate["score"] >= threshold and (new_ids or new_signature or crossed):
        candidate["needs_post"] = True


def merge(state, hits, settings):
    """Put each lead into the candidate it belongs to: shared events, or the same group not long before."""
    reach = timedelta(minutes=settings["lookback_minutes"])
    with state.transaction():
        for lead in sorted(hits, key=lambda h: (h["first_seen"], h["event_ids"][0])):
            existing = state.candidates_for(lead["host"])
            ids = set(lead["event_ids"])
            candidate = next((c for c in existing if ids & set(c["event_ids"])), None) or next(
                (c for c in existing if c["group"] == lead["group"]
                 and parse(lead["first_seen"]) - parse(c["last_seen"]) <= reach
                 and parse(c["first_seen"]) - parse(lead["last_seen"]) <= reach), None)
            if candidate is None:
                key = fingerprint(lead["host"], lead["group"], lead["event_ids"][-1], lead["detector"])
                candidate = _new_candidate(lead["host"], key, lead["group"], lead["first_seen"])
            add(candidate, lead, settings["score_threshold"])
            state.save_candidate(candidate)


def alert_candidate(state, alert, events, settings):
    """Link an alert to the investigation that already holds its events, or start one for it."""
    ids = sorted(e["id"] for e in events)
    hosts = [e["host"] for e in events if e.get("host")]
    host = max(set(hosts), key=hosts.count) if hosts else ""
    candidate = next((c for c in state.candidates_for(host) if set(ids) & set(c["event_ids"])
                      or alert["id"] in c["alert_ids"]), None)
    if candidate is None:
        candidate = _new_candidate(host, f"alert:{alert['id']:08d}", f"alert:{alert['id']}", alert["first_seen"],
                                   "alert")
        candidate["title"] = f"Watchpost alert: {alert['title']}"[:200]
    candidate["alert_ids"] = sorted(set(candidate["alert_ids"]) | {alert["id"]})
    rank = SEVERITIES.index(alert["severity"])
    score = max(settings["score_threshold"], (50, 50, 60, 80, 95)[rank])
    add(candidate, {"detector": f"alert:{alert['rule_id']}"[:64], "score": score, "event_ids": ids,
                    "signature": f"alert|{alert['id']}|{alert['rule_id']}",
                    "reason": f"Watchpost alert {alert['id']} ({alert['severity']}): {alert['title']}. "
                              f"{alert.get('explanation') or ''}"[:500],
                    "first_seen": alert["first_seen"], "last_seen": alert["last_seen"]}, settings["score_threshold"])
    candidate["needs_post"] = True
    state.save_candidate(candidate)
    return candidate


def compact(event, state=None):
    """An event with only what the model needs."""
    out = {"id": event["id"], "time": event["ts"], "type": event.get("event_type")}
    for key in ("user", "effective_user", "operation", "outcome", "src_ip", "dest_ip", "dest_port", "file_path",
                "cwd", "method", "url", "status_code", "pid", "ppid"):
        if event.get(key) not in (None, ""):
            out[key] = event[key] if not isinstance(event[key], str) else event[key][:200]
    if event.get("exe"):
        out["command"] = command(event)[:300]
        out["program"] = event["exe"][:200]
    else:
        out["message"] = (event.get("message") or "")[:300]
    if state is not None and event.get("ppid"):
        parent = state.parent(event)
        if parent:
            out["parent_inferred"] = command(parent)[:150]
    return out


def evidence_events(state, candidate):
    """The candidate's events: from the cache, else the copy kept with it."""
    events = state.by_ids(candidate["event_ids"][-EVIDENCE_LIMIT:])
    have = {e["id"] for e in events}
    events += [e for e in candidate.get("evidence", []) if e["id"] not in have]
    return sorted(events, key=lambda e: (e["ts"], e["id"]))


def bundle(state, candidate, history=(), notes=()):
    events = evidence_events(state, candidate)
    context = skills.gather(state, candidate, events)
    out = {
        "host": candidate["host"],
        "window": [candidate["first_seen"], candidate["last_seen"]],
        "why_selected": candidate["reasons"][-10:],
        "history": skills.historical_search(state, candidate, events),
        "questions": ["What most likely happened?", "Is there an ordinary explanation?",
                      "What should be checked next?"],
        "events": [{**compact(e, state), "flagged": True} for e in events[-30:]],
    }
    if history:
        out["analyst_history"] = list(history)
    if notes:
        out["analyst_notes"] = list(notes)
    size = len(json.dumps(out))
    for event in context:
        item = compact(event)
        size += len(json.dumps(item)) + 2
        if size > BUNDLE_CHARS:
            break
        out["events"].append(item)
    while len(json.dumps(out)) > BUNDLE_CHARS and len(out["events"]) > 1:
        out["events"].pop(0 if len(out["events"]) <= 30 else -1)
    return out


def finding(state, candidate, model):
    """What Watchpost stores. The model can raise the severity the detectors set, never lower it."""
    analysis = candidate.get("analysis")
    events = evidence_events(state, candidate)[-EVIDENCE_LIMIT:]
    candidate["evidence"] = [{k: (v[:1000] if isinstance(v, str) else v) for k, v in e.items()} for e in events]
    severity = score_severity(candidate["score"])
    if analysis:
        severity = max(severity, analysis["severity"], key=SEVERITIES.index)
    # The title names what the agent itself saw, when it saw anything: alert leads are not detector names.
    top = max(candidate["scores"], key=lambda d: (not d.startswith("alert:"), candidate["scores"][d]))
    title = candidate["title"] or f"{LABELS.get(top, top)} on {candidate['host'] or 'an unnamed host'}"
    current = bool(analysis) and analysis["signatures"] == len(candidate["signatures"])
    return {
        "fingerprint": candidate["fingerprint"], "kind": candidate["kind"], "host": candidate["host"],
        "title": title[:200], "severity": severity,
        "summary": analysis["summary"] if analysis else candidate["reasons"][-1],
        "hypothesis": analysis["hypothesis"] if analysis else "",
        "confidence": analysis["confidence"] if analysis else 0,
        "analysed": current, "needs_review": analysis["needs_review"] if analysis else True,
        "detectors": candidate["detectors"][:20], "reasons": candidate["reasons"],
        "alternatives": analysis["alternatives"] if analysis else [],
        "next_steps": analysis["next_steps"] if analysis else [],
        "subjects": candidate.get("subjects", []), "memory": candidate.get("memory", [])[-20:],
        "evidence": candidate["evidence"], "event_ids": candidate["event_ids"], "alert_ids": candidate["alert_ids"],
        "model": model if analysis else "",
        "prompt_tokens": analysis["prompt_tokens"] if analysis else 0,
        "output_tokens": analysis["output_tokens"] if analysis else 0,
        "latency_ms": analysis["latency_ms"] if analysis else 0,
        "first_seen": candidate["first_seen"], "last_seen": candidate["last_seen"],
    }


def backoff(attempts):
    return iso(now() + timedelta(seconds=min(3600, 60 * 2 ** attempts)))
