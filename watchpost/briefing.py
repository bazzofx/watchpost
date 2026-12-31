"""What needs a person today, and what is easy to miss. Read on request from what Watchpost already holds.

No model is asked. Demo (synthetic) events and alerts are left out.
"""

import ipaddress
from datetime import timedelta

from . import agent_api, sources
from .db import iso, now_iso, parse_iso, utcnow

ORDER = {"high": 0, "medium": 1, "low": 2}
_SHOWN = 8


def _item(severity, area, title, detail="", link=""):
    return {"severity": severity, "area": area, "title": title, "detail": detail, "link": link}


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
            yield _item("high" if check["status"] == "failing" else "medium", "Watchpost",
                        f"{check['name']} is {check['status']}", check.get("message", ""), "#health")


def _sources(conn):
    rows = sources.inventory(conn)["sources"]
    for status, severity in (("silent", "high"), ("late", "medium")):
        found = [f"{r['source']}{' on ' + r['host'] if r['host'] else ''}" for r in rows
                 if r["status"] == status and not r["synthetic"] and not r["maintenance"]]
        if found:
            yield _item(severity, "Log sources", f"{_count(len(found), 'log source')} {status}", _names(found),
                        "#health")


def _failures(conn, since):
    failed = conn.execute("SELECT COUNT(*) FROM detection_runs WHERE status = 'failed' AND started_at >= ?",
                          (since,)).fetchone()[0]
    if failed:
        yield _item("high", "Detection", f"{_count(failed, 'detection run')} failed in 24 hours", "", "#health")
    errors = conn.execute("SELECT component, COUNT(*) AS n FROM error_log WHERE created_at >= ? GROUP BY component"
                          " ORDER BY n DESC", (since,)).fetchall()
    if errors:
        yield _item("medium", "Errors", f"{_count(sum(r['n'] for r in errors), 'error')} logged in 24 hours",
                    _names(f"{r['component']} ({r['n']})" for r in errors), "#health")


def _agent(conn):
    status = agent_api.status_of(conn)
    last = status["last_run"]
    if not status["enabled"]:
        yield _item("medium", "Agent", "The agent is switched off", "", "#agent")
    elif last is None:
        yield _item("medium", "Agent", "The agent has never reported", "Start it with start_agent.ps1.", "#agent")
    elif last["age_seconds"] > max(900, status["interval_minutes"] * 180):
        yield _item("high", "Agent", "The agent has stopped reporting", f"Last run {last['finished_at']}", "#agent")
    elif last["status"] != "ok":
        yield _item("medium", "Agent", "The agent's last run had errors", last["error"], "#agent")


def _waiting(conn):
    old = iso(utcnow() - timedelta(hours=1))
    for severity in ("critical", "high", "medium"):
        rows = conn.execute("SELECT title FROM alerts WHERE status = 'open' AND synthetic = 0 AND severity = ?"
                            " AND created_at < ? ORDER BY id DESC", (severity, old)).fetchall()
        if rows:
            yield _item("low" if severity == "medium" else "high", "Alerts",
                        f"{_count(len(rows), severity + ' alert')} nobody has picked up",
                        _names(dict.fromkeys(r["title"] for r in rows)), "#alerts")
    findings = agent_api.list_findings(conn, "open")["counts"].get("open", 0)
    if findings:
        yield _item("medium", "Agent", f"{_count(findings, 'agent finding')} without a verdict",
                    "Marking them teaches the agent.", "#agent/findings")
    notes = conn.execute("SELECT COUNT(*) FROM agent_observations WHERE status = 'open'").fetchone()[0]
    if notes:
        yield _item("low", "Agent", f"{_count(notes, 'oddity')} to look at".replace("odditys", "oddities"), "",
                    "#agent/notes")


def _new(conn, since):
    hosts = conn.execute("SELECT host FROM events WHERE synthetic = 0 AND host IS NOT NULL AND host != ''"
                         " GROUP BY host HAVING MIN(ingested_at) >= ?", (since,)).fetchall()
    if hosts:
        yield _item("medium", "New", f"{_count(len(hosts), 'new host')} started sending",
                    _names(r["host"] for r in hosts), "#endpoints")
    accounts = conn.execute("SELECT DISTINCT user, host FROM events WHERE synthetic = 0 AND event_type = "
                            "'user_created' AND ingested_at >= ?", (since,)).fetchall()
    if accounts:
        yield _item("high", "New", f"{_count(len(accounts), 'account')} created",
                    _names(f"{r['user'] or '?'} on {r['host'] or '?'}" for r in accounts), "#hunt")
    query = ("SELECT DISTINCT host, dest_ip FROM events WHERE synthetic = 0 AND dest_ip IS NOT NULL"
             " AND event_type IN ('fw_allow', 'network_connection') AND ingested_at {} ?")
    earlier = {(r["host"], r["dest_ip"]) for r in conn.execute(query.format("<"), (since,))}
    fresh = [(r["host"], r["dest_ip"]) for r in conn.execute(query.format(">="), (since,))
             if (r["host"], r["dest_ip"]) not in earlier and _public(r["dest_ip"])]
    # With nothing older to compare with, everything would be new.
    if fresh and earlier:
        yield _item("low", "New", f"{_count(len(fresh), 'new outbound destination')} on the internet",
                    _names(f"{host or '?'} → {address}" for host, address in fresh), "#hunt")


def _threats(conn, since):
    row = conn.execute("SELECT COUNT(*) FROM events WHERE synthetic = 0 AND ingested_at >= ?"
                       " AND threat IS NOT NULL AND threat != ''", (since,)).fetchone()[0]
    if row:
        yield _item("high", "Threat intel", f"{_count(row, 'event')} matched a threat list in 24 hours", "", "#hunt")


def _expiring(conn):
    now, soon = now_iso(), iso(utcnow() + timedelta(days=7))
    total = 0
    for table in ("endpoint_exceptions", "process_exceptions", "agent_memories"):
        total += conn.execute(f"SELECT COUNT(*) FROM {table} WHERE revoked_at IS NULL AND expires_at > ?"
                              " AND expires_at <= ?", (now, soon)).fetchone()[0]
    if total:
        yield _item("low", "Exceptions", f"{_count(total, 'exception')} or memories expire within 7 days",
                    "What they quiet will be raised again.", "#endpoints")


def _dropped(conn, since):
    rows = conn.execute("SELECT host, SUM(suppressed) AS n FROM suppression_stats WHERE last_matched >= ?"
                        " GROUP BY host ORDER BY n DESC", (since,)).fetchall()
    if rows:
        yield _item("low", "Dropped logs", f"Log exclusion is active on {_count(len(rows), 'host')}",
                    _names(f"{r['host']}: {r['n']:,} dropped in total" for r in rows), "#endpoints")


def build(conn, health_report):
    since = iso(parse_iso(now_iso()) - timedelta(hours=24))
    items = [*_health(health_report), *_sources(conn), *_failures(conn, since), *_agent(conn), *_waiting(conn),
             *_new(conn, since), *_threats(conn, since), *_expiring(conn), *_dropped(conn, since)]
    items.sort(key=lambda i: ORDER[i["severity"]])
    return {"checked_at": now_iso(), "items": items}
