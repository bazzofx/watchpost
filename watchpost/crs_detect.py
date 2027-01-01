"""Connects the OWASP CRS evaluator (crs.py) to ingest and detection. Off until an admin turns it on.

At ingest, `Screen.evaluate` checks each web request before the database transaction and within a time budget, so
matches are known before aggregation can discard a request. Matches are kept apart from events, which are never
changed:

- crs_matches: the evidence alerts are built from. At most EVIDENCE rows per source, address, category and minute
  for requests of the same or a higher score, so a flood cannot fill it and a weak match cannot crowd out a
  strong one.
- crs_counts: how often each CRS rule matched, one row per rule, source, address and minute, kept 30 days.

One detection rule per category (crs_sqli, crs_xss, ...) alerts when a request's score reaches `score_threshold`.
A match is an attempt: nothing here shows that it worked.
"""

import json
import os
import time
from datetime import timedelta

from . import crs
from . import crs_seclang
from .attack import techniques
from .db import audit, iso, now_iso, parse_iso, transaction
from .diagnostics import record_error

SETTINGS_KEY = "crs"
DEFAULTS = {"enabled": False, "paranoia": 1, "off_for": []}
WEB_TYPES = ("web_request", "web_scan", "web_error")
BUDGET_SECONDS = 30.0   # per upload; the collection agent gives up on a request after 60
EVIDENCE = 5
COUNTS_KEPT_DAYS = 30
EXAMPLES = 3
PREFIX = "crs_"

# category -> (label, alert severity, ATT&CK technique ids, why)
CATEGORIES = {
    "sqli": ("SQL injection", "high", ("T1190",), "a payload aimed at a public-facing application"),
    "rce": ("command injection", "high", ("T1190",), "a payload aimed at a public-facing application"),
    "java": ("Java and Log4Shell attack", "high", ("T1190",), "a payload aimed at a public-facing application"),
    "php": ("PHP injection", "medium", ("T1190",), "a payload aimed at a public-facing application"),
    "generic": ("SSRF and code injection", "medium", ("T1190",), "a payload aimed at a public-facing application"),
    "lfi": ("local file inclusion", "medium", ("T1190",), "a payload aimed at a public-facing application"),
    "rfi": ("remote file inclusion", "medium", ("T1190",), "a payload aimed at a public-facing application"),
    "xss": ("cross-site scripting", "medium", (), "aimed at other users' browsers; a probe shows no technique"),
    "protocol": ("protocol anomaly", "medium", (), "an anomaly, not a technique"),
    "session": ("session fixation", "medium", (), "no matching technique"),
    "scanner": ("security scanner", "medium", ("T1595.002",), "the tool names itself"),
}
PARAMS = {"score_threshold": 5, "window_seconds": 3600, "disabled_ids": [], "ignore_ips": []}


def rule_id(category):
    return PREFIX + category


def is_crs(identifier):
    return isinstance(identifier, str) and identifier.startswith(PREFIX) and identifier[len(PREFIX):] in CATEGORIES


def validate_params(params):
    """The params of a category rule, complete. Raises ValueError with the reason."""
    import ipaddress

    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    unknown = sorted(str(name) for name in set(params) - set(PARAMS))
    if unknown:
        raise ValueError(f"unknown parameter(s): {', '.join(unknown)}. Known parameters: {', '.join(sorted(PARAMS))}")
    merged = {**PARAMS, **params}
    for name, low, high in (("score_threshold", 2, 100), ("window_seconds", 10, 86400 * 7)):
        value = merged[name]
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"{name} must be an integer between {low} and {high}")
    ids = merged["disabled_ids"]
    if (not isinstance(ids, list) or len(ids) > 500
            or not all(type(i) is int and 900000 <= i <= 999999 for i in ids)):
        raise ValueError("disabled_ids must be a list of at most 500 CRS rule ids (900000-999999)")
    addresses = merged["ignore_ips"]
    if not isinstance(addresses, list) or len(addresses) > 1000:
        raise ValueError("ignore_ips must be a list of at most 1000 IP addresses")
    for entry in addresses:
        if not isinstance(entry, str):
            raise ValueError("ignore_ips entries must be IP addresses")
        ipaddress.ip_address(entry)
    return merged


# --- Settings --------------------------------------------------------------------------------

def load_settings(conn):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (SETTINGS_KEY,)).fetchone()
    stored = json.loads(row["value"]) if row else {}
    return {**DEFAULTS, **stored}


def save_settings(conn, actor, data):
    """Change the settings given in `data`; the first time CRS is turned on, add its category rules."""
    settings = load_settings(conn)
    unknown = sorted(str(name) for name in set(data) - set(DEFAULTS))
    if unknown:
        raise ValueError(f"unknown setting(s): {', '.join(unknown)}")
    settings.update(data)
    if type(settings["enabled"]) is not bool:
        raise ValueError("enabled must be true or false")
    if type(settings["paranoia"]) is not int or not 1 <= settings["paranoia"] <= 4:
        raise ValueError("paranoia must be a number from 1 to 4")
    off = settings["off_for"]
    if (not isinstance(off, list) or len(off) > 500
            or not all(isinstance(name, str) and 0 < len(name) <= 200 for name in off)):
        raise ValueError("off_for must be a list of at most 500 server or source names")
    settings["off_for"] = sorted(set(off))
    with transaction(conn):
        conn.execute(
            "INSERT INTO settings(key, value, updated_at, updated_by) VALUES (?,?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at,"
            " updated_by = excluded.updated_by", (SETTINGS_KEY, json.dumps(settings), now_iso(), actor))
        if settings["enabled"]:
            _seed_rules(conn, actor)
        paranoia_lookup(conn)
        audit(conn, actor, "crs_settings", SETTINGS_KEY, settings)
    return settings


def _seed_rules(conn, actor):
    now = now_iso()
    version = crs_seclang.version(crs_seclang.RULES_DIR)
    for category, (label, severity, ids, _) in CATEGORIES.items():
        if conn.execute("SELECT 1 FROM rules WHERE id = ?", (rule_id(category),)).fetchone():
            continue
        params = json.dumps(PARAMS)
        conn.execute(
            "INSERT INTO rules(id, name, description, severity, enabled, params, version, updated_at, updated_by,"
            " techniques) VALUES (?,?,?,?,1,?,1,?,?,?)",
            (rule_id(category), f"OWASP CRS: {label}",
             f"A web request whose OWASP Core Rule Set {version} {label} score reaches `score_threshold`. Checks the "
             "URL, User-Agent and Referer only: bodies, cookies and other headers are not in access logs.",
             severity, params, now, actor, json.dumps(techniques(*ids))))
        conn.execute(
            "INSERT INTO rule_history(rule_id, version, enabled, params, changed_at, changed_by, note)"
            " VALUES (?,?,?,?,?,?,?)", (rule_id(category), 1, 1, params, now, actor, "OWASP CRS turned on"))


def paranoia_lookup(conn):
    """{category: {paranoia level: (rules, extra over level 1)}}, from owasp_paranoia_lookup_difference.

    The table is filled here, and again when the bundled CRS version changes. It counts the rules that can run,
    including any turned off by a change request.
    """
    version = crs_seclang.version(crs_seclang.RULES_DIR)
    rows = conn.execute("SELECT category, paranoia, rules, extra FROM owasp_paranoia_lookup_difference"
                        " WHERE crs_version = ?", (version,)).fetchall()
    if len(rows) != len(CATEGORIES) * 4:
        levels = {category: [] for category in CATEGORIES}
        for rule in crs.engine().rules:
            if rule.detects and rule.status != "unsupported" and rule.category in levels:
                levels[rule.category].append(rule.paranoia)
        rows = []
        for category, found in levels.items():
            base = sum(level <= 1 for level in found)
            for paranoia in range(1, 5):
                total = sum(level <= paranoia for level in found)
                rows.append((category, paranoia, total, total - base))
        with transaction(conn):
            conn.execute("DELETE FROM owasp_paranoia_lookup_difference")
            conn.executemany("INSERT INTO owasp_paranoia_lookup_difference(category, paranoia, rules, extra,"
                             " crs_version) VALUES (?,?,?,?,?)", [(*row, version) for row in rows])
    out = {}
    for category, paranoia, total, extra in rows:
        out.setdefault(category, {})[paranoia] = (total, extra)
    return out


def extra_rules(conn):
    """{alert rule id: how many more CRS rules it runs at the configured level than at level 1}."""
    level = load_settings(conn)["paranoia"]
    return {rule_id(category): levels[level][1] for category, levels in paranoia_lookup(conn).items()}


def disabled_ids(conn):
    out = set()
    for category in CATEGORIES:
        row = conn.execute("SELECT params FROM rules WHERE id = ?", (rule_id(category),)).fetchone()
        if row:
            out.update(json.loads(row["params"]).get("disabled_ids", ()))
    return frozenset(out)


# --- Ingest ----------------------------------------------------------------------------------

def budget_seconds():
    try:
        return max(0.0, float(os.environ.get("SIEM_CRS_SECONDS") or BUDGET_SECONDS))
    except ValueError:
        return BUDGET_SECONDS


class Screen:
    """One batch. `evaluate` before the ingest transaction; `save` inside it, after the events are inserted."""

    def __init__(self, conn, source):
        self.conn, self.source = conn, source or ""
        self.settings = load_settings(conn)
        self.found, self.skipped = {}, 0   # {id(event): [crs.Match]}

    def evaluate(self, events, deadline=None):
        if not self.settings["enabled"]:
            return
        off = {name.casefold() for name in self.settings["off_for"]}
        if self.source.casefold() in off:
            return
        wanted = [e for e in events if e.get("url") and e.get("event_type") in WEB_TYPES
                  and (e.get("host") or "").casefold() not in off]
        if not wanted:
            return
        try:
            engine = crs.engine()
            disabled = disabled_ids(self.conn)
        except Exception as exc:  # ingest must not fail because detection cannot start
            self.skipped = len(wanted)
            self._report(exc)
            return
        self.version, paranoia = engine.version, self.settings["paranoia"]
        deadline, failed = deadline or time.monotonic() + budget_seconds(), None
        for index, event in enumerate(wanted):
            if time.monotonic() >= deadline:
                self.skipped += len(wanted) - index
                break
            try:
                matches = engine.evaluate(event, paranoia, disabled)
            except Exception as exc:
                self.skipped += 1
                failed = exc
                continue
            if matches:
                self.found[id(event)] = matches
        if failed:
            self._report(failed)

    def _report(self, exc):
        record_error(self.conn, "crs", exc,
                     guidance="Some web requests were not checked against the OWASP rules. They are stored as usual.")

    def keys(self, event):
        """[(category, score)] of one event, for aggregation's keep reasons."""
        scores = {}
        for match in self.found.get(id(event), ()):
            scores[match.category] = scores.get(match.category, 0) + match.score
        return sorted(scores.items())

    def save(self, fresh, stored, batch_id):
        """`fresh`: the events this batch brought. `stored`: those inserted, in insert order."""
        if not self.found:
            return
        counts = {}
        for event in fresh:
            for match in self.found.get(id(event), ()):
                key = (match.id, self.source, event.get("src_ip") or "", event["ts"][:16])
                counts[key] = counts.get(key, 0) + 1
        self.conn.executemany(
            "INSERT INTO crs_counts(crs_id, source, src_ip, minute, total) VALUES (?,?,?,?,?)"
            " ON CONFLICT(crs_id, source, src_ip, minute) DO UPDATE SET total = total + excluded.total",
            [(*key, total) for key, total in counts.items()])
        ids = [r[0] for r in self.conn.execute("SELECT id FROM events WHERE batch_id = ? ORDER BY id", (batch_id,))]
        self.keep(zip(stored, ids))
        cutoff = iso(parse_iso(now_iso()) - timedelta(days=COUNTS_KEPT_DAYS))[:16]
        self.conn.execute("DELETE FROM crs_counts WHERE minute < ?", (cutoff,))

    def keep(self, stored):
        """Write the evidence rows of [(event, stored id)], within the flood limit."""
        held = {}   # (address, category, minute): scores of the rows already kept
        rows = []
        for event, event_id in stored:
            address, minute = event.get("src_ip") or "", event["ts"][:16]
            for category, score in self.keys(event):
                key = (address, category, minute)
                if key not in held:
                    held[key] = [r[0] for r in self.conn.execute(
                        "SELECT score FROM crs_matches WHERE source = ? AND src_ip = ? AND category = ?"
                        " AND minute = ?", (self.source, *key))]
                if sum(1 for other in held[key] if other >= score) >= EVIDENCE:
                    continue
                held[key].append(score)
                detail = [{"id": m.id, "score": m.score, "field": m.field, "matched": m.matched, "msg": m.msg,
                           "paranoia": m.paranoia} for m in self.found[id(event)] if m.category == category]
                rows.append((event_id, category, score, json.dumps(detail), self.version, self.source, address,
                             minute))
        self.conn.executemany(
            "INSERT OR IGNORE INTO crs_matches(event_id, category, score, rules, crs_version, source, src_ip, minute)"
            " VALUES (?,?,?,?,?,?,?,?)", rows)


# --- Detection -------------------------------------------------------------------------------

def add_matches(conn, events):
    """Attach each event's stored matches as event["crs"] = {category: [rule]}, for the category rules."""
    if not events or conn.execute("SELECT 1 FROM crs_matches LIMIT 1").fetchone() is None:
        return
    by_id = {e["id"]: e for e in events}
    low = min(e["ts"] for e in events)[:16]
    high = max(e["ts"] for e in events)[:16]
    for row in conn.execute("SELECT event_id, category, rules FROM crs_matches WHERE minute >= ? AND minute <= ?",
                            (low, high)):
        event = by_id.get(row["event_id"])
        if event is not None:
            event.setdefault("crs", {})[row["category"]] = json.loads(row["rules"])


def run(category, events, params):
    """Findings of one category rule: per source address, the requests whose score reaches the threshold."""
    from .rules import _filtered, _finding, _group
    from .web_rules import _windows

    disabled, threshold = set(params["disabled_ids"]), params["score_threshold"]
    hits = {}
    for event in _filtered([e for e in events if category in e.get("crs", ())], params, WEB_TYPES):
        matched = [m for m in event["crs"][category] if m["id"] not in disabled]
        if sum(m["score"] for m in matched) >= threshold:
            hits[event["id"]] = (event, matched)
    label = CATEGORIES[category][0]
    findings = []
    for ip, group in _group([event for event, _ in hits.values()], "src_ip").items():
        for cluster in _windows(group, params["window_seconds"], lambda e: None, lambda e: None, lambda: True):
            seen = {}
            for event in cluster:
                for m in hits[event["id"]][1]:
                    seen.setdefault(m["id"], f"{m['id']} {m['msg']} ({m['field']}: {m['matched'][:60]})")
            examples = list(seen.values())
            more = f" and {len(examples) - EXAMPLES} more" if len(examples) > EXAMPLES else ""
            count = len(cluster)
            findings.append(_finding(
                ip, cluster, f"OWASP CRS: {label} attempt from {ip}",
                f"{count} stored request{'s' if count != 1 else ''} from {ip} matched OWASP CRS {label} rules with a "
                f"score of at least {threshold}: {'; '.join(examples[:EXAMPLES])}{more}. "
                "An attempt, not proof it worked. Only the URL, User-Agent and Referer were checked."))
    return findings


# --- The settings screen ---------------------------------------------------------------------

SOURCE_URL = "https://github.com/coreruleset/coreruleset/"
RULES_URL = SOURCE_URL + "tree/v{version}/rules"
SCAN_LIMIT = 20000
MATCHES_LIMIT = 50


def attack_of(rule):
    """(techniques, confidence, why) for one CRS rule. A match is an attempt, so nothing claims success."""
    if rule.id == 913100:
        return techniques("T1595.002"), "high", "the User-Agent names a scanning tool"
    if rule.id in (930120, 930130, 930140):
        return techniques("T1595.003"), "low", "probing for known files"
    if rule.id == 934110:
        return techniques("T1190", "T1552.005"), "medium", "the request names a cloud metadata service"
    if 921110 <= rule.id <= 921190:
        return techniques("T1190"), "low", "request smuggling or splitting against the web stack"
    _, _, ids, why = CATEGORIES[rule.category]
    if not ids:
        return [], None, why
    return techniques(*ids), "low" if rule.paranoia >= 3 else "medium", why


def overview(conn):
    """Settings, every CRS detection rule with whether it runs here and why not, and the servers."""
    from .attack_links import for_crs_rule

    engine = crs.engine()
    settings = load_settings(conn)
    disabled = disabled_ids(conn)
    counts = {r["crs_id"]: r["total"] for r in conn.execute(
        "SELECT crs_id, SUM(total) AS total FROM crs_counts GROUP BY crs_id")}
    rules = []
    for rule in engine.rules:
        if not rule.detects or rule.category not in CATEGORIES:
            continue
        mapped, confidence, why = attack_of(rule)
        rules.append({"id": rule.id, "msg": rule.msg, "category": rule.category, "file": rule.file,
                      "paranoia": rule.paranoia, "severity": rule.severity, "status": rule.status,
                      "reason": rule.reason, "techniques": mapped, "confidence": confidence, "rationale": why,
                      "related": for_crs_rule(rule.id, rule.category),
                      "enabled": rule.id not in disabled, "matches": counts.get(rule.id, 0)})
    extra = extra_rules(conn)
    since = iso(parse_iso(now_iso()) - timedelta(days=1))
    skipped = conn.execute("SELECT COALESCE(SUM(crs_skipped), 0) FROM ingest_batches WHERE created_at >= ?",
                           (since,)).fetchone()[0]
    # Only sources with requests CRS can check; kernel, auth and audit logs have no URL.
    servers = {r[0] for r in conn.execute(
        f"SELECT DISTINCT source FROM events WHERE event_type IN ({','.join('?' * len(WEB_TYPES))})"
        " AND url IS NOT NULL", WEB_TYPES)}
    return {"settings": settings, "version": engine.version, "source": SOURCE_URL,
            "rules_url": RULES_URL.format(version=engine.version), "skipped_24h": skipped,
            "servers": sorted(servers | set(settings["off_for"])),
            "categories": [{"category": name, "label": values[0], "rule_id": rule_id(name), "severity": values[1],
                            "extra": extra[rule_id(name)]}
                           for name, values in CATEGORIES.items()],
            "rules": rules}


def matched_events(conn, crs_id):
    """The newest stored events one CRS rule matched."""
    rows = conn.execute(
        "SELECT e.id, e.ts, e.source, e.src_ip, e.method, e.url, e.status_code FROM crs_matches m"
        " JOIN events e ON e.id = m.event_id WHERE m.rules LIKE ? ORDER BY e.ts DESC, e.id DESC LIMIT ?",
        (f'%{{"id": {int(crs_id)},%', MATCHES_LIMIT))
    return [dict(r) for r in rows]


def scan(conn):
    """Check stored web requests that have no match yet, newest first, within the time budget.

    Adds evidence only; `crs_counts` counts requests as they arrive, so a repeated scan cannot inflate it.
    Run detection afterwards to raise the alerts.
    """
    if not load_settings(conn)["enabled"]:
        raise ValueError("turn OWASP CRS on first")
    rows = [dict(r) for r in conn.execute(
        "SELECT id, ts, source, host, event_type, src_ip, method, url, http_version, user_agent, referer,"
        " status_code FROM events WHERE url IS NOT NULL AND event_type IN ('web_request', 'web_scan', 'web_error')"
        " AND id NOT IN (SELECT event_id FROM crs_matches) ORDER BY id DESC LIMIT ?", (SCAN_LIMIT,))]
    deadline = time.monotonic() + budget_seconds()
    by_source = {}
    for row in rows:
        by_source.setdefault(row["source"], []).append(row)
    found = skipped = 0
    for source, events in by_source.items():
        screen = Screen(conn, source)
        screen.evaluate(events, deadline)
        skipped += screen.skipped
        if screen.found:
            found += len(screen.found)
            with transaction(conn):
                screen.keep((event, event["id"]) for event in events)
    return {"checked": len(rows) - skipped, "skipped": skipped, "matched": found}
