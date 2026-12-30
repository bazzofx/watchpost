"""Playback: the stored events of a time window, in the order they happened. Reads only; nothing is written.

Real data only: synthetic events and alerts (demo data, the storyline) are left out and counted, so a viewer
can tell an empty window from a window that only holds demo data. The attack stages come from the ATT&CK
tactics of the rules behind the alerts, so a stage is only shown when a detection supports it.
"""

from datetime import timedelta

from . import attack, endpoints, geocountry
from .db import iso, parse_iso, row_to_dict
from .normalize import EventError, parse_timestamp
from .queries import QueryError

MAX_EVENTS = 2000       # routine events sent to the browser; a busier window is sampled evenly
MAX_ALERTS = 200
MAX_EVIDENCE = 500      # events behind an alert are sent on top of the sample
BUCKETS = 120

STAGES = (
    ("recon", "Recon", ("Reconnaissance", "Discovery")),
    ("credential_attack", "Credential attack", ("Credential Access",)),
    ("foothold", "Foothold", ("Initial Access", "Execution")),
    ("escalation", "Escalation", ("Privilege Escalation", "Persistence", "Defense Impairment")),
    ("lateral", "Lateral movement", ("Lateral Movement",)),
    ("exfiltration", "Exfiltration", ("Collection", "Command and Control", "Exfiltration")),
)
_STAGE_OF = {tactic: key for key, _, tactics in STAGES for tactic in tactics}
_FIELDS = "id, ts, host, source, event_type, severity, user, src_ip, dest_ip, dest_port, message"


def _time(params, name):
    try:
        return parse_iso(parse_timestamp(params.get(name)))
    except EventError as exc:
        raise QueryError(f"{name}: {exc}")


def _stages(techniques):
    """Stage keys of one rule's techniques, in kill-chain order. Unknown ids give nothing."""
    found = set()
    for technique_id in attack._stored_technique_ids(techniques):
        found.add(_STAGE_OF.get(attack.technique(technique_id)["tactic"]))
    return [key for key, _, _ in STAGES if key in found]


def _place(events):
    """Mark each event with the country at the other end of its link, from the local table (geocountry.py).

    A public source is inbound. Otherwise a public destination is outbound. Private and unlisted addresses
    have no country. Returns {code: place} for the codes used.
    """
    places = {}
    for event in events:
        for ip, outbound in ((event["src_ip"], False), (event["dest_ip"], True)):
            code = geocountry.country(ip) if ip else None
            if code:
                place = geocountry.COUNTRIES[code]
                places[code] = {"name": place["name"], "lat": place["lat"], "lon": place["lon"]}
                event["country"], event["outbound"] = code, outbound
                break
    return places


def _incidents(conn, alerts):
    """Incidents of these alerts, each placed where it opened: at its second alert, or its only one."""
    if not alerts:
        return []
    at = {a["id"]: a["at"] for a in alerts}
    found = {}
    for row in conn.execute(
            "SELECT i.id, i.title, i.severity, ia.alert_id FROM incident_alerts ia"
            " JOIN incidents i ON i.id = ia.incident_id AND i.synthetic = 0"
            f" WHERE ia.alert_id IN ({','.join('?' * len(at))})", tuple(at)):
        item = found.setdefault(row["id"], {"id": row["id"], "title": row["title"], "severity": row["severity"], "times": []})
        item["times"].append(at[row["alert_id"]])
    for item in found.values():
        times = sorted(item.pop("times"))
        item["at"] = times[min(1, len(times) - 1)]
    return sorted(found.values(), key=lambda i: (i["at"], i["id"]))


def window(conn, params):
    """GET /api/playback?start=&end=[&host=]: what happened in the window, ready to play in order."""
    start_at, end_at = _time(params, "start"), _time(params, "end")
    if end_at <= start_at:
        raise QueryError("end must be after start")
    start, end = iso(start_at), iso(end_at)
    host = params.get("host")
    scope, scope_args = "1", ()
    if host:
        host = endpoints._known_host(conn, host)
        scope, scope_args = endpoints._scope(conn, host, endpoints.Gate(conn))
    span = f"ts >= ? AND ts <= ? AND ({scope})"
    where, args = f"{span} AND synthetic = 0", (start, end, *scope_args)

    seconds = (end_at - start_at).total_seconds()
    width = seconds / BUCKETS
    buckets = [{"start": iso(start_at + timedelta(seconds=i * width)), "events": 0, "severe": 0} for i in range(BUCKETS)]
    total = 0
    for index, events, severe in conn.execute(
            "SELECT MIN(CAST((julianday(ts) - julianday(?)) * 86400 / ? AS INTEGER), ?) AS b, COUNT(*),"
            f" SUM(severity IN ('high', 'critical')) FROM events WHERE {where} GROUP BY b",
            (start, width, BUCKETS - 1, *args)):
        bucket = buckets[max(0, index)]
        bucket["events"] += events
        bucket["severe"] += severe
        total += events

    step = max(1, -(-total // MAX_EVENTS))
    picked = {r["id"]: dict(r) for r in conn.execute(
        f"SELECT {_FIELDS} FROM (SELECT {_FIELDS}, ROW_NUMBER() OVER (ORDER BY ts, id) AS n"
        f" FROM events WHERE {where}) WHERE (n - 1) % ? = 0 ORDER BY ts, id LIMIT ?", (*args, step, MAX_EVENTS))}

    hits = (f"FROM (SELECT id, ts FROM events WHERE {where}) e JOIN alert_events ae ON ae.event_id = e.id"
            " JOIN alerts a ON a.id = ae.alert_id AND a.synthetic = 0")
    alert_total = conn.execute(f"SELECT COUNT(DISTINCT a.id) {hits}", args).fetchone()[0]
    alerts = []   # each placed at its last evidence: before that, the replay has not seen all of it
    for row in conn.execute(
            "SELECT a.id, a.title, a.severity, a.rule_id, MAX(e.ts) AS at,"
            f" (SELECT techniques FROM rules WHERE rules.id = a.rule_id) AS techniques {hits}"
            " GROUP BY a.id ORDER BY at, a.id LIMIT ?", (*args, MAX_ALERTS)):
        item = row_to_dict(row, ["techniques"])
        item["stages"] = _stages(item.pop("techniques"))
        alerts.append(item)
    # Sampling must not lose the events that raised an alert.
    evidence = [dict(r) for r in conn.execute(
        f"SELECT {', '.join('v.' + f for f in _FIELDS.split(', '))} FROM events v WHERE v.id IN"
        f" (SELECT e.id {hits}) ORDER BY v.ts, v.id LIMIT ?", (*args, MAX_EVIDENCE))]
    picked.update((e["id"], e) for e in evidence)
    events = sorted(picked.values(), key=lambda e: (e["ts"], e["id"]))

    return {
        "start": start, "end": end, "host": host or None,
        "countries": _place(events), "incidents": _incidents(conn, alerts),
        "total": total, "events": events, "sampled": len(events) < total,
        "synthetic_hidden": conn.execute(
            f"SELECT COUNT(*) FROM events WHERE {span} AND synthetic = 1", args).fetchone()[0],
        "alerts": alerts, "alert_total": alert_total,
        "buckets": buckets,
        "stages": [{"key": key, "name": name} for key, name, _ in STAGES],
    }
