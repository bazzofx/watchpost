"""What needs a person today, and what is easy to miss. Read on request from what Watchpost already holds.

No model is asked. Demo (synthetic) events and alerts are left out.

Each item carries why it was raised and the rows that were counted, read in the same pass, so the console
(and the chat in agent_chat.py) explains exactly what was flagged. A dismissed item stays hidden until
something joins it that was not there when it was dismissed, or for DISMISS_DAYS.
"""

import ipaddress
import json
from datetime import timedelta

from . import agent_api, sources, threat_intel
from .db import audit, iso, now_iso, parse_iso, transaction, utcnow
from .diagnostics import redact_cut

ORDER = {"high": 0, "medium": 1, "low": 2}
_SHOWN = 8
_ROWS = 25            # newest rows kept with an item
_MARKS = 2000
DISMISS_DAYS = 7


def _item(severity, area, key, title, why, mark, columns=(), rows=(), *, total=None, detail="", link=""):
    """`mark` names what the item is about: ids (compared by the highest) or names (compared as a set)."""
    rows = [{"cells": ["" if c is None else redact_cut(str(c), 240) for c in cells], "link": href}
            for cells, href in rows]
    mark = sorted(set(mark))
    return {"severity": severity, "area": area, "key": key, "title": title, "detail": detail, "link": link,
            "why": why, "columns": list(columns), "rows": rows[:_ROWS],
            "total": len(rows) if total is None else total,
            "mark": mark[-_MARKS:]}


def _names(values):
    values = list(values)
    more = len(values) - _SHOWN
    return ", ".join(values[:_SHOWN]) + (f" and {more} more" if more > 0 else "")


def _count(number, word):
    return f"{number} {word}{'' if number == 1 else 's'}"


def _public(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _health(report):
    for check in report.get("checks", []):
        if check["status"] != "ok":
            message = check.get("message", "")
            yield _item("high" if check["status"] == "failing" else "medium", "Watchpost", f"health:{check['name']}",
                        f"{check['name']} is {check['status']}",
                        "Watchpost's own health check did not pass. While it fails, detection or storage may be"
                        " incomplete.", [check["status"]], ["Check", "Status", "Message"],
                        [([check["name"], check["status"], message], "#health")], detail=message, link="#health")


def _sources(conn):
    rows = sources.inventory(conn)["sources"]
    for status, severity in (("silent", "high"), ("late", "medium")):
        found = [r for r in rows if r["status"] == status and not r["synthetic"] and not r["maintenance"]]
        if found:
            names = [f"{r['source']}{' on ' + r['host'] if r['host'] else ''}" for r in found]
            yield _item(severity, "Log sources", f"sources:{status}", f"{_count(len(found), 'log source')} {status}",
                        f"A source is {status} when nothing has arrived from it for longer than it usually takes."
                        " The server may be off, the shipper stopped, or someone switched logging off.",
                        names, ["Source", "Host", "Last event"],
                        [([r["source"], r["host"], r.get("last_seen")], "#health") for r in found],
                        detail=_names(names), link="#health")


def _failures(conn, since):
    failed = conn.execute("SELECT id, started_at, error FROM detection_runs WHERE status = 'failed'"
                          " AND started_at >= ? ORDER BY id DESC", (since,)).fetchall()
    if failed:
        yield _item("high", "Detection", "detection:failed", f"{_count(len(failed), 'detection run')} failed in 24 hours",
                    "A failed run means the rules did not check the events uploaded at that time.",
                    [r["id"] for r in failed], ["Time", "Error"],
                    [([r["started_at"], r["error"]], "#health") for r in failed], link="#health")
    errors = conn.execute("SELECT id, created_at, component, message FROM error_log WHERE created_at >= ?"
                          " ORDER BY id DESC", (since,)).fetchall()
    if errors:
        per = {}
        for r in errors:
            per[r["component"]] = per.get(r["component"], 0) + 1
        yield _item("medium", "Errors", "errors:logged", f"{_count(len(errors), 'error')} logged in 24 hours",
                    "Watchpost recorded errors of its own. They are listed on the Health page.",
                    [r["id"] for r in errors], ["Time", "Component", "Message"],
                    [([r["created_at"], r["component"], r["message"]], "#health") for r in errors],
                    detail=_names(f"{name} ({n})" for name, n in sorted(per.items(), key=lambda x: -x[1])),
                    link="#health")


def _agent(conn):
    status = agent_api.status_of(conn)
    last = status["last_run"]

    def item(severity, title, why, mark, detail=""):
        rows = [(["Last run", last["finished_at"]], "#agent"), (["Result", last["status"]], "#agent"),
                (["Error", last["error"]], "#agent")] if last else []
        return _item(severity, "Agent", "agent:state", title, why, [mark], ["", ""], rows, detail=detail,
                     link="#agent")

    if not status["enabled"]:
        updated = agent_api.get_settings(conn)["updated_at"] or ""
        yield item("medium", "The agent is switched off", "Someone turned the agent off in its settings, so nothing"
                   " reviews the logs.", f"off {updated}")
    elif last is None:
        yield item("medium", "The agent has never reported", "Watchpost has no run from watchpost-agent.", "never",
                   "Start it with start_agent.ps1.")
    elif last["age_seconds"] > max(900, status["interval_minutes"] * 180):
        yield item("high", "The agent has stopped reporting", f"It should run every {status['interval_minutes']}"
                   " minutes and has missed several runs.", f"stopped {last['finished_at']}",
                   f"Last run {last['finished_at']}")
    elif last["status"] != "ok":
        yield item("medium", "The agent's last run had errors", "The newest run finished with errors.",
                   f"error {last['error']}", last["error"])


def _waiting(conn):
    old = iso(utcnow() - timedelta(hours=1))
    for severity in ("critical", "high", "medium"):
        rows = conn.execute("SELECT id, title, created_at, severity_note FROM alerts WHERE status = 'open'"
                            " AND synthetic = 0 AND severity = ? AND created_at < ? ORDER BY id DESC",
                            (severity, old)).fetchall()
        if rows:
            yield _item("low" if severity == "medium" else "high", "Alerts", f"alerts:{severity}",
                        f"{_count(len(rows), severity + ' alert')} nobody has picked up",
                        f"These {severity} alerts have been open for more than an hour and nobody has taken them.",
                        [r["id"] for r in rows], ["Alert", "Title", "Raised", "Note"],
                        [([f"#{r['id']}", r["title"], r["created_at"], r["severity_note"]], f"#alerts/{r['id']}")
                         for r in rows], detail=_names(dict.fromkeys(r["title"] for r in rows)), link="#alerts")
    listed = agent_api.list_findings(conn, "open")
    findings = listed["counts"].get("open", 0)
    if findings:
        yield _item("medium", "Agent", "agent:findings", f"{_count(findings, 'agent finding')} without a verdict",
                    "The agent raised these and nobody has said whether they were right.",
                    [f["id"] for f in listed["findings"]], ["Severity", "Host", "Title", "Summary"],
                    [([f["severity"], f["host"], f["title"], f["summary"]], "#agent/findings")
                     for f in listed["findings"]], total=findings, detail="Marking them teaches the agent.",
                    link="#agent/findings")
    notes = conn.execute("SELECT id, host, title, detail FROM agent_observations WHERE status = 'open'"
                         " ORDER BY id DESC").fetchall()
    if notes:
        yield _item("low", "Agent", "agent:notes",
                    f"{_count(len(notes), 'oddity')} to look at".replace("odditys", "oddities"),
                    "Things too weak to be findings, such as a program seen for the first time.",
                    [r["id"] for r in notes], ["Host", "Note", "Detail"],
                    [([r["host"], r["title"], r["detail"]], "#agent/notes") for r in notes], link="#agent/notes")


def _new(conn, since):
    hosts = conn.execute("SELECT host, MIN(ingested_at) AS first, COUNT(*) AS n FROM events WHERE synthetic = 0"
                         " AND host IS NOT NULL AND host != '' GROUP BY host HAVING MIN(ingested_at) >= ?",
                         (since,)).fetchall()
    if hosts:
        yield _item("medium", "New", "new:hosts", f"{_count(len(hosts), 'new host')} started sending",
                    "Nothing was ever received from these hosts before the last 24 hours. Check you expected them.",
                    [r["host"] for r in hosts], ["Host", "First received", "Events"],
                    [([r["host"], r["first"], r["n"]], "#endpoints") for r in hosts],
                    detail=_names(r["host"] for r in hosts), link="#endpoints")
    accounts = conn.execute("SELECT id, ts, user, host, message FROM events WHERE synthetic = 0 AND event_type = "
                            "'user_created' AND ingested_at >= ? ORDER BY id DESC", (since,)).fetchall()
    if accounts:
        pairs = list(dict.fromkeys((r["user"] or "?", r["host"] or "?") for r in accounts))
        link = "#hunt/" + "event_type%3Auser_created"
        yield _item("high", "New", "new:accounts", f"{_count(len(pairs), 'account')} created",
                    "An account was created on a server. It is normal after planned work and a common way for an"
                    " intruder to keep access.", [r["id"] for r in accounts], ["Time", "Account", "Host", "Message"],
                    [([r["ts"], r["user"], r["host"], r["message"]], link) for r in accounts],
                    detail=_names(f"{user} on {host}" for user, host in pairs), link=link)
    query = ("SELECT host, dest_ip, dest_port, ts FROM events WHERE synthetic = 0 AND dest_ip IS NOT NULL"
             " AND event_type IN ('fw_allow', 'network_connection') AND ingested_at {} ?")
    earlier = {(r["host"], r["dest_ip"]) for r in conn.execute(query.format("<"), (since,))}
    fresh = {}
    for r in conn.execute(query.format(">="), (since,)):
        pair = (r["host"], r["dest_ip"])
        if pair not in earlier and _public(r["dest_ip"]):
            seen = fresh.setdefault(pair, {"port": r["dest_port"], "last": r["ts"], "n": 0})
            seen["n"] += 1
            seen["last"] = max(seen["last"], r["ts"])
    # With nothing older to compare with, everything would be new.
    if fresh and earlier:
        yield _item("low", "New", "new:destinations",
                    f"{_count(len(fresh), 'new outbound destination')} on the internet",
                    "A server connected to a public address it had not contacted before the last 24 hours.",
                    [f"{host or '?'} {address}" for host, address in fresh],
                    ["Host", "Address", "Port", "Connections", "Latest"],
                    [([host, address, v["port"], v["n"], v["last"]], f"#hunt/dest_ip%3A{address}")
                     for (host, address), v in fresh.items()],
                    detail=_names(f"{host or '?'} → {address}" for host, address in fresh), link="#hunt")


def _threats(conn, since):
    where = "synthetic = 0 AND ingested_at >= ? AND threat IS NOT NULL AND threat != ''"
    total, newest = conn.execute(f"SELECT COUNT(*), MAX(id) FROM events WHERE {where}", (since,)).fetchone()
    if not total:
        return
    events = [dict(r) for r in conn.execute(
        "SELECT ts, host, src_ip, dest_ip, dest_port, event_type, threat, message FROM events WHERE "
        f"{where} ORDER BY id DESC LIMIT ?", (since, _MARKS))]
    listed = [f"{m['address']} ({m['label']}) in {_count(m['events'], 'event')}"
              for m in threat_intel.matches(conn, events)]
    link = "#hunt/threat%3A%2A%20synthetic%3A0"
    yield _item("high", "Threat intel", "threat:events", f"{_count(total, 'event')} matched a threat list in 24 hours",
                "The source or destination address of these events is on a threat list you loaded. A listing is a"
                " reason to look, not proof of compromise: check the direction and whether the connection succeeded."
                + (f" Listed addresses: {_names(listed)}." if listed else ""),
                [newest], ["Time", "Host", "Source", "Destination", "Type", "Listed as", "Message"],
                [([e["ts"], e["host"], e["src_ip"],
                   f"{e['dest_ip']}:{e['dest_port']}" if e["dest_ip"] and e["dest_port"] else e["dest_ip"],
                   e["event_type"], e["threat"], e["message"]], link) for e in events[:_ROWS]],
                total=total, detail=_names(listed), link=link)


def _expiring(conn):
    now, soon = now_iso(), iso(utcnow() + timedelta(days=7))
    found = []
    for table, kind, link in (("endpoint_exceptions", "Connections Whitelist", "#endpoints"),
                              ("process_exceptions", "Process Log Exclusion", "#endpoints"),
                              ("agent_memories", "Agent memory", "#agent/memory")):
        for r in conn.execute(f"SELECT id, reason, expires_at FROM {table} WHERE revoked_at IS NULL"
                              " AND expires_at > ? AND expires_at <= ? ORDER BY expires_at", (now, soon)):
            found.append((f"{table} {r['id']}", [kind, r["reason"], r["expires_at"]], link))
    if found:
        yield _item("low", "Exceptions", "exceptions:expiring",
                    f"{_count(len(found), 'exception')} or memories expire within 7 days",
                    "When one expires, what it kept quiet will be raised again.", [f[0] for f in found],
                    ["Kind", "Reason", "Expires"], [(cells, link) for _, cells, link in found],
                    detail="What they quiet will be raised again.", link="#endpoints")


def _dropped(conn, since):
    rows = conn.execute("SELECT host, SUM(suppressed) AS n FROM suppression_stats WHERE last_matched >= ?"
                        " GROUP BY host ORDER BY n DESC", (since,)).fetchall()
    if rows:
        yield _item("low", "Dropped logs", "logs:dropped", f"Log exclusion is active on {_count(len(rows), 'host')}",
                    "Process Log Exclusion dropped events on these hosts in the last 24 hours. Dropped events are not"
                    " stored, so make sure the exclusions are still the ones you want.",
                    [r["host"] or "" for r in rows], ["Host", "Dropped in total"],
                    [([r["host"], f"{r['n']:,}"], "#endpoints") for r in rows],
                    detail=_names(f"{r['host']}: {r['n']:,} dropped in total" for r in rows), link="#endpoints")


def _collect(conn, health_report):
    since = iso(parse_iso(now_iso()) - timedelta(hours=24))
    items = [*_health(health_report), *_sources(conn), *_failures(conn, since), *_agent(conn), *_waiting(conn),
             *_new(conn, since), *_threats(conn, since), *_expiring(conn), *_dropped(conn, since)]
    items.sort(key=lambda i: ORDER[i["severity"]])
    return items


def _covered(mark, dismissed):
    """Whether everything the item is about now was already there when it was dismissed."""
    if mark and dismissed and all(isinstance(v, int) for v in [*mark, *dismissed]):
        return max(mark) <= max(dismissed)
    return set(mark) <= set(dismissed)


def build(conn, health_report):
    cutoff = iso(utcnow() - timedelta(days=DISMISS_DAYS))
    rows = {r["key"]: r for r in conn.execute("SELECT * FROM briefing_dismissals WHERE dismissed_at >= ?", (cutoff,))}
    items, dismissed = [], []
    for item in _collect(conn, health_report):
        row = rows.get(item["key"])
        if row and _covered(item["mark"], json.loads(row["mark"])):
            dismissed.append({**item, "dismissed_by": row["dismissed_by"], "dismissed_at": row["dismissed_at"]})
        else:
            items.append(item)
    return {"checked_at": now_iso(), "items": items, "dismissed": dismissed}


def find(conn, health_report, key):
    """The item with this key as it stands now, dismissed or not."""
    for item in _collect(conn, health_report):
        if item["key"] == key:
            return item
    raise agent_api.AgentApiError("this item is no longer on the list", 404)


def _key(value):
    if not isinstance(value, str) or not 0 < len(value) <= 200:
        raise agent_api.AgentApiError("key must be a text of at most 200 characters")
    return value


def dismiss(conn, data, actor):
    """`mark` is what the person was shown, so anything that arrived since brings the item back."""
    key, mark = _key(data.get("key")), data.get("mark")
    if not isinstance(mark, list) or len(mark) > _MARKS or any(
            isinstance(v, bool) or not isinstance(v, (int, str)) or (isinstance(v, str) and len(v) > 2000)
            for v in mark):
        raise agent_api.AgentApiError("mark must be the list the item came with")
    with transaction(conn):
        conn.execute("INSERT INTO briefing_dismissals(key, mark, dismissed_by, dismissed_at) VALUES (?, ?, ?, ?)"
                     " ON CONFLICT(key) DO UPDATE SET mark = excluded.mark, dismissed_by = excluded.dismissed_by,"
                     " dismissed_at = excluded.dismissed_at", (key, json.dumps(mark), actor, now_iso()))
        audit(conn, actor, "briefing_item_dismissed", key)
    return {"key": key, "dismissed": True}


def restore(conn, data, actor):
    key = _key(data.get("key"))
    with transaction(conn):
        if conn.execute("DELETE FROM briefing_dismissals WHERE key = ?", (key,)).rowcount:
            audit(conn, actor, "briefing_item_restored", key)
    return {"key": key, "dismissed": False}
