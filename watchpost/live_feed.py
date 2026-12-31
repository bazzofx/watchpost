"""The Live Feed UI, the HQ location and the globe spin: display settings an admin changes under Admin > UI.

- `live_feed_ui`: when on, the dashboard globe draws a stream from each country whose public addresses appear
  as the source of recently received logs to HQ. Off by default.
- `hq_country`: the country HQ is drawn in. Empty keeps the original demo site.
- `globe_spin_seconds`: how long the dashboard globe takes to turn once by itself, 0 to 1000. 0 holds it still.
  The default is 72.

All change drawings only. Rules, alerts and the synthetic geo table (geo.py) never read them.
"""

import threading
import time
from datetime import timedelta

from . import geo, geocountry, public
from .db import audit, iso, now_iso, transaction, utcnow
from .queries import RANK_SEVERITY

WINDOW_MINUTES = 60
SCAN_LIMIT = 50000      # newest events considered, so a busy hour cannot slow the dashboard
COUNTRY_LIMIT = 30      # streams drawn; the rest are counted in countries_omitted
SPIN_DEFAULT = 72       # seconds for one turn of the globe
SPIN_MAX = 1000
CACHE_SECONDS = 2.0
_KEYS = {"enabled": "live_feed_ui", "hq": "hq_country", "spin_seconds": "globe_spin_seconds"}
_RANK = {name: rank for rank, name in RANK_SEVERITY.items()}
_cache = {}
_lock = threading.Lock()


class LiveFeedError(Exception):
    status = 400


def get_settings(conn):
    rows = {r["key"]: r["value"] for r in conn.execute(
        "SELECT key, value FROM settings WHERE key IN (?, ?, ?, 'globe_spin')", tuple(_KEYS.values()))}
    hq = rows.get(_KEYS["hq"], "")
    return {"enabled": rows.get(_KEYS["enabled"]) == "1", "hq": hq if hq in geocountry.COUNTRIES else "",
            "spin_seconds": _spin_seconds(rows)}


def _spin_seconds(rows):
    saved = rows.get(_KEYS["spin_seconds"], "")
    if saved.isdecimal() and int(saved) <= SPIN_MAX:
        return int(saved)
    return 0 if rows.get("globe_spin") == "0" else SPIN_DEFAULT  # the earlier on/off setting


def hq_site(code):
    """Where HQ is drawn: the chosen country, or the demo site when none is chosen."""
    place = geocountry.COUNTRIES.get(code)
    if place:
        return {"name": f"HQ, {place['name']}", "lat": place["lat"], "lon": place["lon"], "code": code}
    site = geo.locate(public.HQ_ADDRESS)
    return {"name": site["city"], "lat": site["lat"], "lon": site["lon"], "code": ""}


def overview(conn):
    """The Admin card: current values and every country that can be HQ."""
    options = sorted(({"code": c["code"], "name": c["name"]} for c in geocountry.COUNTRIES.values()),
                     key=lambda c: c["name"].casefold())
    return {**get_settings(conn), "countries": options, "default_hq": hq_site("")["name"],
            "data_date": geocountry.data_date()}


def save_settings(conn, data, actor):
    if set(data) - {"spin_seconds"} != {"enabled", "hq"}:
        raise LiveFeedError("expected enabled, hq and optionally spin_seconds")
    enabled, hq = data["enabled"], data["hq"]
    spin = data.get("spin_seconds", get_settings(conn)["spin_seconds"])
    if type(spin) is not int or not 0 <= spin <= SPIN_MAX:
        raise LiveFeedError(f"spin_seconds must be a whole number from 0 to {SPIN_MAX}")
    if not isinstance(enabled, bool):
        raise LiveFeedError("enabled must be true or false")
    if not isinstance(hq, str) or (hq and hq not in geocountry.COUNTRIES):
        raise LiveFeedError("hq must be a country code from the list, or empty for the demo site")
    with transaction(conn):
        for field, value in (("enabled", str(int(enabled))), ("hq", hq), ("spin_seconds", str(spin))):
            conn.execute("INSERT INTO settings(key, value, updated_at, updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO "
                         "UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                         (_KEYS[field], value, now_iso(), actor))
        audit(conn, actor, "live_feed_settings_updated", hq or "demo site", {"live_feed_ui": enabled, "globe_spin_seconds": spin})
    return overview(conn)


def _traffic(conn):
    """Events received in the window, per source country, busiest first."""
    since = iso(utcnow() - timedelta(minutes=WINDOW_MINUTES))
    newest = conn.execute("SELECT MAX(id) FROM events").fetchone()[0] or 0
    countries, unknown = {}, 0
    for row in conn.execute(
            "SELECT src_ip, severity, COUNT(*) AS n, MAX(id) AS last_id FROM events WHERE id > ? AND ingested_at >= ?"
            " AND src_ip IS NOT NULL AND src_ip != '' GROUP BY src_ip, severity", (newest - SCAN_LIMIT, since)):
        code = geocountry.country(row["src_ip"])
        if code is None:
            unknown += row["n"] if geocountry.public_address(row["src_ip"]) else 0
            continue
        item = countries.setdefault(code, {**geocountry.COUNTRIES[code], "events": 0, "severity": "info",
                                           "last_id": 0, "ips": set()})
        item["events"] += row["n"]
        item["ips"].add(row["src_ip"])
        item["last_id"] = max(item["last_id"], row["last_id"])
        if _RANK.get(row["severity"], 0) > _RANK.get(item["severity"], 0):
            item["severity"] = row["severity"]
    ranked = sorted(countries.values(), key=lambda c: (-c["events"], c["name"]))
    return {"countries": [{**c, "ips": len(c["ips"])} for c in ranked[:COUNTRY_LIMIT]],
            "countries_omitted": max(0, len(ranked) - COUNTRY_LIMIT), "events_unknown": unknown}


def snapshot(conn, config):
    """What the globe draws. The traffic is counted at most once per CACHE_SECONDS, and not at all when off."""
    settings = get_settings(conn)
    result = {"enabled": settings["enabled"], "spin_seconds": settings["spin_seconds"], "hq": hq_site(settings["hq"]),
              "window_minutes": WINDOW_MINUTES,
              "countries": [], "countries_omitted": 0, "events_unknown": 0}
    if not settings["enabled"]:
        return result
    with _lock:
        hit = _cache.get(config.db_path)
        if not hit or time.monotonic() - hit[0] >= CACHE_SECONDS:
            hit = _cache[config.db_path] = (time.monotonic(), _traffic(conn))
    return {**result, **hit[1]}


def clear_cache():
    with _lock:
        _cache.clear()
