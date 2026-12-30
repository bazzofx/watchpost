"""Countries behind the alerts, for the signed-in dashboard map. Display only.

Each public address in alert evidence is looked up in the local country table (geocountry.py); nothing leaves
this machine. A public source is an inbound route (country to HQ). A public destination is an outbound one
(HQ to country): for the new-egress-destination rule, or when the source has no country (a LAN address).
Private, documentation and unlisted addresses have no country and are never placed. Rules, alerts and the
synthetic geo table (geo.py) never read any of this.
"""

import threading
import time
from collections import Counter, defaultdict

from . import geo, geocountry, queries

CACHE_SECONDS = 5.0
COUNTRY_LIMIT = 30  # routes drawn, busiest first
OUTBOUND_RULES = frozenset(("server_egress_new_dest",))  # the other end of these is the destination
_RANK = {name: rank for rank, name in queries.RANK_SEVERITY.items()}
_cache = {}
_lock = threading.Lock()


def name_of(ip):
    """What to call one address in a list: its country, or why it has none."""
    code = geocountry.country(ip) if ip else None
    if code:
        return geocountry.COUNTRIES[code]["name"]
    return "private network" if geo.is_internal(ip) else "no country"


def locate(ip):
    """{"city": country name} for a graph node, or None. "city" is the key the map filters by."""
    code = geocountry.country(ip) if ip else None
    return {"city": geocountry.COUNTRIES[code]["name"]} if code else None


def _build(conn):
    severity = queries.SEVERITY_RANK_SQL
    found = {}
    unmapped = set()
    for row in conn.execute(
            "SELECT e.id AS event, e.src_ip, e.dest_ip, a.rule_id, ia.incident_id AS incident,"
            f" MAX({severity.format(col='e.severity')}, {severity.format(col='a.severity')}) AS rank"
            " FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id JOIN events e ON e.id = ae.event_id"
            " LEFT JOIN incident_alerts ia ON ia.alert_id = a.id"):
        ends = [(row["src_ip"], False), (row["dest_ip"], True)]
        if row["rule_id"] in OUTBOUND_RULES:
            ends.reverse()
        for ip, outbound in ends:
            code = geocountry.country(ip) if ip else None
            if code:
                break
        else:
            if row["src_ip"]:
                unmapped.add(row["src_ip"])
            continue
        item = found.setdefault(code, {"events": {}, "ips": set(), "rank": 0, "incidents": defaultdict(set)})
        item["events"][row["event"]] = outbound
        item["ips"].add(ip)
        item["rank"] = max(item["rank"], row["rank"])
        if row["incident"] is not None:
            item["incidents"][row["incident"]].add(row["event"])
    arcs = []
    for code, item in found.items():
        place = geocountry.COUNTRIES[code]
        incidents = Counter({incident: len(events) for incident, events in item["incidents"].items()})
        arcs.append({"city": place["name"], "code": code, "lat": place["lat"], "lon": place["lon"],
                     "count": len(item["events"]), "ips": len(item["ips"]),
                     "severity": queries.RANK_SEVERITY[item["rank"]],
                     "incident": max(incidents, key=lambda i: (incidents[i], i)) if incidents else None,
                     "outbound": sum(item["events"].values()) * 2 > len(item["events"])})
    arcs.sort(key=lambda arc: (-arc["count"], -_RANK[arc["severity"]], arc["city"]))
    return {"arcs": arcs[:COUNTRY_LIMIT], "unmapped": len(unmapped)}


def snapshot(conn, config):
    """The routes for this database, rebuilt at most once per CACHE_SECONDS."""
    with _lock:
        now = time.monotonic()
        hit = _cache.get(config.db_path)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
        data = _build(conn)
        _cache[config.db_path] = (time.monotonic(), data)
        return data


def clear_cache():
    with _lock:
        _cache.clear()
