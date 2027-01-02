"""Remove an endpoint and everything stored for it (Endpoints page, admins).

An endpoint exists through its stored events and, once retention has taken some, its `endpoint_history` rows, so
removing it means deleting both and what was built on them.
Nothing is remembered about the removal outside the audit log: when the machine sends again, the endpoint is
back as a new one, with no learning, exceptions or history.

Deleted: its events (also those of sources without a host that belong to it), alerts whose evidence is only its
events, with their notes and playbooks, incidents left without an alert, its learning periods, pool entries,
exceptions, silent-alert switch, process patterns and suppression counters, the agent's findings about it, and ingest batches left empty. Alerts that also hold another machine's events stay, with less
evidence. Kept: the audit log, retention archive files, rules, assets, maintenance windows and API tokens.
"""

from . import correlate as correlate_mod
from . import endpoints, engine
from .db import audit, now_iso, transaction

# Rows that hang off an alert. alert_group_keys, where it exists, follows the alert by foreign key.
_ALERT_TABLES = ("alert_events", "alert_notes", "alert_activity", "incident_alerts", "playbook_runs",
                 "playbook_steps", "playbook_outbox")
_GONE_EVENTS = "SELECT id FROM temp.gone_events"
_GONE_ALERTS = "SELECT id FROM temp.gone_alerts"


def _temp_table(conn, name, select, args=()):
    conn.execute(f"DROP TABLE IF EXISTS temp.{name}")
    conn.execute(f"CREATE TEMP TABLE {name} AS {select}", args)
    conn.execute(f"CREATE INDEX temp.idx_{name} ON {name}(id)")


def _count(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM temp.{table}").fetchone()[0]


def _trim_alerts(conn, now):
    """Delete the alerts left without evidence and recount the others. Returns (removed, trimmed)."""
    _temp_table(conn, "hit_alerts",
                f"SELECT DISTINCT alert_id AS id FROM alert_events WHERE event_id IN ({_GONE_EVENTS})")
    conn.execute(f"DELETE FROM alert_events WHERE event_id IN ({_GONE_EVENTS})")
    _temp_table(conn, "gone_alerts", "SELECT id FROM temp.hit_alerts WHERE id NOT IN (SELECT alert_id FROM alert_events)")
    _temp_table(conn, "hit_incidents", "SELECT DISTINCT incident_id AS id FROM incident_alerts"
                                       " WHERE alert_id IN (SELECT id FROM temp.hit_alerts)")
    removed, trimmed = _count(conn, "gone_alerts"), _count(conn, "hit_alerts") - _count(conn, "gone_alerts")
    for table in _ALERT_TABLES:
        conn.execute(f"DELETE FROM {table} WHERE alert_id IN ({_GONE_ALERTS})")
    conn.execute(f"DELETE FROM alerts WHERE id IN ({_GONE_ALERTS})")
    conn.execute(f"UPDATE learning_findings SET alert_id = NULL WHERE alert_id IN ({_GONE_ALERTS})")
    for row in conn.execute("SELECT ae.alert_id, COUNT(*) AS n, MIN(e.ts) AS first, MAX(e.ts) AS last"
                            " FROM alert_events ae JOIN events e ON e.id = ae.event_id"
                            " WHERE ae.alert_id IN (SELECT id FROM temp.hit_alerts) GROUP BY ae.alert_id").fetchall():
        conn.execute("UPDATE alerts SET event_count = ?, first_seen = ?, last_seen = ?, updated_at = ? WHERE id = ?",
                     (row["n"], row["first"], row["last"], now, row["alert_id"]))
    return removed, trimmed


def _refresh_incidents(conn, now):
    """Delete the touched incidents that lost every alert and summarize the rest again. Returns how many went."""
    removed = 0
    tactics = {r["id"]: [t["tactic"] for t in r["techniques"]] for r in engine.load_rules(conn, enabled_only=False)}
    for (incident_id,) in conn.execute("SELECT id FROM temp.hit_incidents").fetchall():
        members = [dict(r) for r in conn.execute(
            "SELECT a.* FROM alerts a JOIN incident_alerts ia ON ia.alert_id = a.id WHERE ia.incident_id = ?",
            (incident_id,))]
        if not members:
            removed += conn.execute("DELETE FROM incidents WHERE id = ?", (incident_id,)).rowcount
            continue
        for alert in members:
            entities = {k: set() for k in correlate_mod.ENTITY_TYPES}
            for row in conn.execute("SELECT e.src_ip, e.user, e.host FROM alert_events ae"
                                    " JOIN events e ON e.id = ae.event_id WHERE ae.alert_id = ?", (alert["id"],)):
                for kind in correlate_mod.ENTITY_TYPES:
                    if row[kind]:
                        entities[kind].add(correlate_mod.entity_key(kind, row[kind]))
            alert["entities"] = {k: sorted(v) for k, v in entities.items()}
            alert["tactics"] = tactics.get(alert["rule_id"], [])
        conn.execute(
            "UPDATE incidents SET title = ?, severity = ?, first_seen = ?, last_seen = ?, entities = ?, stages = ?,"
            " alert_count = ?, synthetic = ?, patterns = ?, updated_at = ? WHERE id = ?",
            (*engine._incident_values(correlate_mod.summarize(members)), now, incident_id))
    return removed


def _remove_learning(conn, host):
    """This endpoint's learning, and its events inside other endpoints' pools."""
    conn.execute("DELETE FROM learning_finding_events WHERE finding_id IN"
                 " (SELECT id FROM learning_findings WHERE host = ? COLLATE NOCASE)", (host,))
    conn.execute("DELETE FROM learning_findings WHERE host = ? COLLATE NOCASE", (host,))
    _temp_table(conn, "hit_findings", "SELECT DISTINCT finding_id AS id FROM learning_finding_events"
                                      f" WHERE event_id IN ({_GONE_EVENTS})")
    conn.execute(f"DELETE FROM learning_finding_events WHERE event_id IN ({_GONE_EVENTS})")
    conn.execute("UPDATE learning_findings SET event_count ="
                 " (SELECT COUNT(*) FROM learning_finding_events le WHERE le.finding_id = learning_findings.id)"
                 " WHERE id IN (SELECT id FROM temp.hit_findings)")
    conn.execute("DELETE FROM learning_findings WHERE id IN (SELECT id FROM temp.hit_findings) AND event_count = 0")
    conn.execute("DELETE FROM endpoint_exceptions WHERE host = ? COLLATE NOCASE", (host,))
    conn.execute("DELETE FROM endpoint_learning WHERE host = ? COLLATE NOCASE", (host,))
    conn.execute("DELETE FROM endpoint_silence_mutes WHERE host = ?", (host,))
    conn.execute("DELETE FROM endpoint_egress_mutes WHERE host = ?", (host,))
    conn.execute("DELETE FROM suppression_stats WHERE host = ? COLLATE NOCASE", (host,))
    conn.execute("DELETE FROM trained_pool_stats WHERE host = ? COLLATE NOCASE", (host,))
    conn.execute("DELETE FROM process_exceptions WHERE host = ? COLLATE NOCASE", (host,))
    conn.execute("DELETE FROM process_patterns WHERE host = ? COLLATE NOCASE", (host,))
    conn.execute("DELETE FROM process_groups WHERE host = ? COLLATE NOCASE", (host,))


def _remove_behaviours(conn, host):
    """This endpoint's traffic summaries and counters, while its events still name its sources without a host.
    The archive files of aggregated lines are shared by every source and are left alone."""
    mine = (f"SELECT source FROM events WHERE id IN ({_GONE_EVENTS}) AND host IS NULL")
    conn.execute(f"DELETE FROM crs_counts WHERE source IN ({mine})")
    conn.execute(f"DELETE FROM behaviour_minutes WHERE source IN ({mine}) OR source IN"
                 " (SELECT source FROM behaviours WHERE host = ? COLLATE NOCASE)", (host,))
    conn.execute(f"DELETE FROM behaviours WHERE host = ? COLLATE NOCASE OR source IN ({mine})", (host,))


def remove_endpoint(conn, host, actor):
    """Delete one endpoint's data, all or nothing. No detection run happens meanwhile."""
    with engine._detection_lock, transaction(conn):
        host, now = endpoints._known_host(conn, host), now_iso()
        # Which sources without a host are its own is decided while its events are still there.
        scope, args = endpoints._scope(conn, host, endpoints.Gate(conn))
        _temp_table(conn, "gone_events", f"SELECT id, batch_id FROM events WHERE {scope}", args)
        counts = {"events": _count(conn, "gone_events")}
        counts["alerts"], counts["alerts_trimmed"] = _trim_alerts(conn, now)
        counts["incidents"] = _refresh_incidents(conn, now)
        _remove_learning(conn, host)
        _remove_behaviours(conn, host)
        conn.execute("DELETE FROM endpoint_history WHERE host = ?", (host,))
        conn.execute("DELETE FROM agent_findings WHERE host = ? COLLATE NOCASE", (host,))
        conn.execute(f"DELETE FROM events WHERE id IN ({_GONE_EVENTS})")
        conn.execute("DELETE FROM ingest_batches WHERE id IN (SELECT batch_id FROM temp.gone_events)"
                     " AND NOT EXISTS (SELECT 1 FROM events e WHERE e.batch_id = ingest_batches.id)")
        for name in ("gone_events", "hit_alerts", "gone_alerts", "hit_incidents", "hit_findings"):
            conn.execute(f"DROP TABLE temp.{name}")
        audit(conn, actor, "endpoint_removed", host, counts)
    return {"host": host, **counts}
