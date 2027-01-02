"""Endpoints: the machines that send logs, their learning stage, and the exceptions learned for them.

An endpoint is a host name seen in stored events. Before retention takes events out of the database, what is
known about each endpoint is kept (`endpoint_history`); one with no stored events left is shown as offline until it
is removed or sends again. A source that never names a host (an nginx access log)
belongs to the endpoint whose name starts the source name (`web01-nginx-shop` belongs to `web01`), when the
same account or token has sent logs for both. Nothing has to change on the machine itself.

Stages, from the endpoint's newest `endpoint_learning` row and the clock:

- monitoring: no learning yet. Findings become alerts.
- learning:   findings built on this endpoint's logs go to the learning pool instead of the alert queue.
- review:     learning was finished, or its time ran out. New activity alerts again, and the pool is
              analysed for exceptions.
- ready:      an admin marked the endpoint ready. It keeps the "learned" badge and its exceptions, and the
              pool is empty: entries without a decision are removed, and alert if the rule fires again.

What decides is when Watchpost *received* the evidence, not the time of the detection run. A later rescan of
the same events therefore gives the same answer, and finishing does not release the pool as a burst of alerts.

An exception is an endpoint, a rule and the conditions every piece of evidence must match. It is applied after
the rule ran, so the activity still counts as history. (Dropping it before, as `ignore_dest` does, can leave a
rule without a baseline and silence it for an attacker's address too.) Evidence on a threat list is never hidden.
"""

import ipaddress
import json
from datetime import timedelta

from . import ip_normalize
from . import rules as rules_mod
from . import sources as sources_mod
from .db import audit, iso, now_iso, parse_iso, transaction

DEFAULT_LEARN_DAYS, MAX_LEARN_DAYS = 7, 30
MAX_EXCEPTION_DAYS = 90   # the same bound as a tuning exception (improve.py)
MAX_EXCEPTIONS_PER_REQUEST = 100
MAX_REMOVED_PER_REQUEST = 2000
MAX_BULK_ALERTS = 500
FIELDS = ("src_ip", "user", "dest_ip", "dest_port")
ADDRESS_FIELDS = ("src_ip", "dest_ip")
WIDEST = {4: 16, 6: 48}      # the widest network an exception may name
ROTATION = {4: 24, 6: 64}    # two or more addresses this close, on one port, are suggested as one network
POOL_LIMIT = 200
SUGGESTION_LIMIT = 100
RECENT_EVENTS = 20
SUBMITTER_SAMPLE = 500
ALERT_SAMPLE = 500
SQL_CHUNK = 500              # SQLite refuses a statement with too many values

EGRESS_RULE = "server_egress_new_dest"
# Silence is a fact about the pipeline, not the endpoint's behaviour, and nothing is learned from a machine that
# stopped sending. Planned silence is a maintenance window, or an admin turns the alert off for the endpoint
# (set_silence_mute).
NEVER_LEARNED = (sources_mod.RULE_ID,)
# These describe an attack that worked or a control that was switched off. Repetition does not make them normal.
ALWAYS_CHECK = ("success_after_failures", "impossible_geo_login", "privilege_escalation_after_login",
                "cloud_logging_disabled", "cloud_iam_change_by_new_principal", "runtime_reverse_shell")


class EndpointError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def fold(value):
    """ASCII case folding, as SQLite NOCASE and the other host keys do it."""
    return sources_mod._ascii_fold(value or "")


# --- Which endpoint an event belongs to -----------------------------------------------------------

def _submitters(conn, column, value):
    """Who sent the newest events of a host or source."""
    return {r[0] for r in conn.execute(
        "SELECT DISTINCT b.submitted_by FROM (SELECT batch_id FROM events"
        f" WHERE {column} = ? COLLATE NOCASE ORDER BY ts DESC LIMIT ?) e"
        " JOIN ingest_batches b ON b.id = e.batch_id", (value, SUBMITTER_SAMPLE))}


def source_owner(conn, source):
    """The endpoint a source without a host belongs to, as stored, or None. The longest matching name wins."""
    parts = (source or "").split("-")
    for size in range(len(parts) - 1, 0, -1):
        row = conn.execute("SELECT host FROM events WHERE host = ? COLLATE NOCASE LIMIT 1",
                           ("-".join(parts[:size]),)).fetchone()
        if row:
            shared = _submitters(conn, "host", row["host"]) & _submitters(conn, "source", source)
            return row["host"] if shared else None
    # Its endpoint's own events may have aged out while this log is still arriving.
    row = conn.execute("SELECT host FROM endpoint_history WHERE source = ? AND hostless = 1", (source,)).fetchone()
    return row["host"] if row else None


# --- Endpoints whose events have aged out ----------------------------------------------------------

def note_history(conn, rows):
    """Keep (host, source, hostless, first_seen, last_seen, synthetic) rows. The caller holds the transaction."""
    conn.executemany(
        "INSERT INTO endpoint_history(host, source, hostless, first_seen, last_seen, synthetic) VALUES (?,?,?,?,?,?)"
        " ON CONFLICT(host, source) DO UPDATE SET first_seen = MIN(first_seen, excluded.first_seen),"
        " last_seen = MAX(last_seen, excluded.last_seen), synthetic = MIN(synthetic, excluded.synthetic)", rows)


def remember(conn):
    """Keep every endpoint the stored events show now. Retention calls this before it deletes any."""
    with transaction(conn):
        pairs = [dict(r) for r in conn.execute(
            "SELECT host, source, MIN(ingested_at) AS first_seen, MAX(ingested_at) AS last_seen,"
            " MIN(synthetic) AS synthetic FROM events GROUP BY source, host")]
        names = {fold(p["host"]): p["host"] for p in pairs if p["host"]}
        gate, rows = Gate(conn), []
        for p in pairs:
            host = p["host"] or names.get(gate.endpoint({"host": None, "source": p["source"]}))
            if host:
                rows.append((host, p["source"] or "", int(not p["host"]), p["first_seen"], p["last_seen"],
                             p["synthetic"]))
        note_history(conn, rows)


def _history(conn):
    out = {}
    for r in conn.execute("SELECT * FROM endpoint_history ORDER BY last_seen"):
        out.setdefault(fold(r["host"]), []).append(dict(r))
    return out


def _add_offline(conn, found):
    """Put back the endpoints retention emptied, and mark one that sent nothing for a day and has only old
    evidence left as offline too."""
    for key, rows in _history(conn).items():
        item = found.get(key)
        if item is None:
            found[key] = {"host": rows[-1]["host"], "sources": [
                {"source": fold(r["source"]), "assigned": bool(r["hostless"]), "state": "offline",
                 "why": f"no stored log; the last one arrived {r['last_seen']}", "first_seen": r["first_seen"],
                 "last_seen": r["last_seen"], "events_24h": 0, "events": 0, "synthetic": bool(r["synthetic"])}
                for r in rows]}
            continue
        known = {fold(r["source"]): r for r in rows}
        quiet = not any(s["events_24h"] for s in item["sources"])
        for s in item["sources"]:
            past = known.get(fold(s["source"]))
            if past:
                s["first_seen"] = min(s["first_seen"], past["first_seen"])
                s["last_seen"] = max(s["last_seen"], past["last_seen"])
            # Too little is left to judge a cadence from, which would otherwise read as a new, reporting source.
            if quiet and s["state"] in ("new", "reporting"):
                s.update(state="offline", why=f"no log in the last 24 hours; the last one arrived {s['last_seen']}")


def _periods(conn, category="findings"):
    """Learning periods of one category (None: all of them), oldest first."""
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM endpoint_learning WHERE ? IS NULL OR category = ? ORDER BY id", (category, category))]
    for r in rows:
        r["end"] = min(r["finished_at"] or r["ends_at"], r["ends_at"])
    return rows


def _stage(period, now):
    if period is None:
        return "monitoring"
    if period["ready_at"]:
        return "ready"
    return "learning" if now < period["end"] else "review"


# --- Conditions -----------------------------------------------------------------------------------

def _network(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except (ValueError, TypeError):
        return None


def clean_conditions(conditions):
    """Validated conditions in the form they are stored and compared in."""
    if not isinstance(conditions, dict) or set(conditions) - set(FIELDS):
        raise EndpointError(f"conditions must be an object with any of {', '.join(FIELDS)}")
    out = {}
    for field in FIELDS:
        value = conditions.get(field)
        if value is None or value == "":
            continue
        if field in ADDRESS_FIELDS:
            net = _network(value.strip()) if isinstance(value, str) else None
            if net is None:
                raise EndpointError(f"{field} must be an address or a network such as 192.0.2.0/24")
            if net.prefixlen < WIDEST[net.version]:
                raise EndpointError(f"{field} is too wide: /{WIDEST[net.version]} is the widest network allowed")
            out[field] = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        elif field == "dest_port":
            if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 65536:
                raise EndpointError("dest_port must be a number between 1 and 65535")
            out[field] = value
        else:
            if not isinstance(value, str) or not 0 < len(value.strip()) <= 256 or not value.isprintable():
                raise EndpointError("user must be 1-256 printable characters")
            out[field] = fold(value.strip())
    return out


def _compile(conditions):
    return [(f, _network(v) if f in ADDRESS_FIELDS else v) for f, v in conditions.items()]


def _matches(compiled, event):
    for field, wanted in compiled:
        value = event.get(field)
        if value is None:
            return False
        if field in ADDRESS_FIELDS:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                return False
            if address.version != wanted.version or address not in wanted:
                return False
        elif (fold(value) if field == "user" else value) != wanted:
            return False
    return True


# --- The gate a detection run passes its findings through -------------------------------------------

def _plain_execution(event):
    """A successful auditd execution under the key wp_exec alone, on no threat list."""
    message = event.get("message") or ""
    return (event.get("event_type") == "process_start" and not event.get("threat")
            and (event.get("source") or "").endswith("-audit") and message.startswith("Process Executed ")
            and message.endswith(" key=wp_exec") and "[Failed" not in message)


class Gate:
    """Sorts one run's findings into alerts, the learning pool, and learned exceptions.

    With no endpoint learning and no exception it is off, and detection behaves exactly as without it.
    """

    def __init__(self, conn):
        now = now_iso()
        self.conn, self.owners = conn, {}
        self.periods, self.exceptions, self.process_periods = {}, {}, {}
        for p in _periods(conn, None):
            kind = self.process_periods if p["category"] == "process" else self.periods
            kind.setdefault(fold(p["host"]), []).append(p)
        for x in conn.execute("SELECT * FROM endpoint_exceptions WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", (now,)):
            self.exceptions.setdefault((fold(x["host"]), x["rule_id"]), []).append(_compile(json.loads(x["conditions"])))
        self.active = bool(self.periods or self.exceptions or self.process_periods)

    def endpoint(self, event):
        if event.get("host"):
            return fold(event["host"])
        source = event.get("source")
        if source not in self.owners:
            self.owners[source] = fold(source_owner(self.conn, source)) or None
        return self.owners[source]

    def excepted(self, rule_id, events):
        """Whether every event is covered by an exception of its own endpoint."""
        if not self.exceptions or not events:
            return False
        for e in events:
            if e.get("threat"):
                return False
            options = self.exceptions.get((self.endpoint(e), rule_id))
            if not options or not any(_matches(c, e) for c in options):
                return False
        return True

    def period(self, rule_id, events):
        """The learning period that holds a finding, or None when it should alert.

        Every endpoint in the evidence must have been learning when its newest event arrived. An attack that
        also touches an endpoint that is not learning is an alert.
        """
        if not events or rule_id in NEVER_LEARNED:
            return None
        found = self._holding(self.periods, events)
        # A server learning its processes also holds findings that rest on ordinary executions alone.
        if found is None and all(_plain_execution(e) for e in events):
            found = self._holding(self.process_periods, events)
        return found

    def _holding(self, periods, events):
        if not periods:
            return None
        newest = {}
        for e in events:
            endpoint = self.endpoint(e)
            newest[endpoint] = max(newest.get(endpoint, ""), e["ingested_at"])
        held = []
        for endpoint, arrived in newest.items():
            found = next((p for p in periods.get(endpoint, ()) if p["started_at"] <= arrived < p["end"]), None)
            if found is None:
                return None
            held.append((arrived, found["id"], found))
        return max(held, key=lambda h: h[:2])[2]

    def sort(self, rule_id, findings, by_id):
        """(findings that alert, [(period, finding)] to pool, how many an exception hides)."""
        alerts, pooled, hidden = [], [], 0
        for finding in findings:
            events = [by_id[i] for i in finding["event_ids"]]
            if self.excepted(rule_id, events):
                hidden += 1
                continue
            period = self.period(rule_id, events)
            if period:
                pooled.append((period, finding))
            else:
                alerts.append(finding)
        return alerts, pooled, hidden


# --- The learning pool ------------------------------------------------------------------------------

def _chunks(ids):
    for i in range(0, len(ids), SQL_CHUNK):
        yield ids[i:i + SQL_CHUNK]


def pool_finding(conn, rule, period, finding, synthetic, weigh):
    """Create or extend the would-be alert of a finding. Mirrors engine._apply_finding.

    Returns 'created', 'updated', 'unchanged', or 'alerted' when an analyst already raised this one as a real
    alert: its new evidence belongs there.
    """
    ids = finding["event_ids"]
    known, alerted = set(), False
    for part in _chunks(ids):
        for row in conn.execute(
                "SELECT le.event_id, l.status FROM learning_finding_events le"
                " JOIN learning_findings l ON l.id = le.finding_id WHERE l.rule_id = ? AND l.group_key = ?"
                f" AND le.event_id IN ({','.join('?' * len(part))})", (rule["id"], finding["group_key"], *part)):
            known.add(row["event_id"])
            alerted = alerted or row["status"] == "alerted"
    if len(known) == len(set(ids)):
        return "unchanged"
    if alerted:
        return "alerted"
    now = now_iso()
    pad = timedelta(seconds=rule["params"].get("window_seconds", 3600))
    existing = conn.execute(
        "SELECT * FROM learning_findings WHERE learning_id = ? AND rule_id = ? AND group_key = ?"
        " AND last_seen >= ? AND first_seen <= ? ORDER BY id DESC LIMIT 1",
        (period["id"], rule["id"], finding["group_key"], iso(parse_iso(finding["first_seen"]) - pad),
         iso(parse_iso(finding["last_seen"]) + pad))).fetchone()
    if existing and existing["status"] == "alerted":
        return "alerted"
    if existing:
        finding_id = existing["id"]
    else:
        finding_id = conn.execute(
            "INSERT INTO learning_findings(learning_id, host, rule_id, rule_version, group_key, severity, title,"
            " explanation, first_seen, last_seen, event_count, synthetic, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,0,?,?,?)",
            (period["id"], period["host"], rule["id"], rule["version"], finding["group_key"], rule["severity"],
             finding["title"], finding["explanation"], finding["first_seen"], finding["last_seen"], int(synthetic),
             now, now)).lastrowid
    conn.executemany("INSERT OR IGNORE INTO learning_finding_events(finding_id, event_id) VALUES (?,?)",
                     [(finding_id, i) for i in ids])
    evidence = [dict(r) for r in conn.execute(
        "SELECT e.host, e.src_ip, e.dest_ip, e.threat FROM learning_finding_events le"
        " JOIN events e ON e.id = le.event_id WHERE le.finding_id = ?", (finding_id,))]
    # New evidence reopens the question an exception had settled: it did not cover this evidence. What an admin
    # removed stays removed. The row is kept so that a rescan does not find it again.
    conn.execute(
        "UPDATE learning_findings SET last_seen = MAX(last_seen, ?), first_seen = MIN(first_seen, ?), event_count = ?,"
        " title = ?, explanation = ?, severity = ?, synthetic = ?, updated_at = ?,"
        " status = CASE status WHEN 'removed' THEN 'removed' ELSE 'pending' END WHERE id = ?",
        (finding["last_seen"], finding["first_seen"], len(evidence), finding["title"], finding["explanation"],
         weigh(rule, evidence)["severity"], int(synthetic and (existing is None or bool(existing["synthetic"]))),
         now, finding_id))
    return "updated" if existing else "created"


def _pool_events(conn, finding_ids):
    """{finding id: its evidence}, with the fields the gate reads."""
    out = {i: [] for i in finding_ids}
    for part in _chunks(finding_ids):
        for r in conn.execute(
                "SELECT le.finding_id, e.id, e.host, e.source, e.src_ip, e.user, e.dest_ip, e.dest_port, e.threat,"
                " e.ingested_at FROM learning_finding_events le JOIN events e ON e.id = le.event_id"
                f" WHERE le.finding_id IN ({','.join('?' * len(part))})", part):
            out[r["finding_id"]].append(dict(r))
    return out


def _settle(conn, host):
    """Mark which pool entries the active exceptions cover now."""
    rows = conn.execute("SELECT id, rule_id, status FROM learning_findings WHERE host = ? COLLATE NOCASE"
                        " AND status IN ('pending', 'excepted')", (host,)).fetchall()
    events, gate = _pool_events(conn, [r["id"] for r in rows]), Gate(conn)
    for r in rows:
        status = "excepted" if gate.excepted(r["rule_id"], events[r["id"]]) else "pending"
        if status != r["status"]:
            conn.execute("UPDATE learning_findings SET status = ? WHERE id = ?", (status, r["id"]))


# --- Suggestions --------------------------------------------------------------------------------------

def _scope(conn, host, gate):
    """SQL for "this endpoint's events": its host name, plus the sources without a host that belong to it."""
    owned = [r[0] for r in conn.execute("SELECT DISTINCT source FROM events WHERE host IS NULL")
             if gate.endpoint({"host": None, "source": r[0]}) == fold(host)]
    clause = "host = ? COLLATE NOCASE"
    if owned:
        clause = f"({clause} OR (host IS NULL AND source IN ({','.join('?' * len(owned))})))"
    return clause, [host, *owned]


def _is_public(value):
    return rules_mod._public_dest(value)


def _alert_evidence(conn, rule_id):
    """Evidence and verdict of the rule's newest alerts, to compare a candidate exception with."""
    out = {}
    for r in conn.execute(
            "SELECT a.id AS alert_id, a.disposition, e.host, e.source, e.src_ip, e.user, e.dest_ip, e.dest_port"
            " FROM (SELECT id, disposition FROM alerts WHERE rule_id = ? ORDER BY id DESC LIMIT ?) a"
            " JOIN alert_events ae ON ae.alert_id = a.id JOIN events e ON e.id = ae.event_id",
            (rule_id, ALERT_SAMPLE)):
        out.setdefault(r["alert_id"], {"disposition": r["disposition"], "events": []})["events"].append(dict(r))
    return out


def _covered_alerts(gate, host, conditions, evidence):
    compiled = _compile(conditions)
    return {i: a["disposition"] for i, a in evidence.items()
            if all(gate.endpoint(e) == fold(host) and _matches(compiled, e) for e in a["events"])}


def _candidates(rule_id, events, seen):
    """The narrowest conditions that cover one pool entry, as a list of condition dicts ([] when none do)."""
    if rule_id == EGRESS_RULE:
        # The source address is the endpoint itself, so only where it connects to matters.
        pairs = sorted({(e["dest_ip"], e["dest_port"]) for e in events if e["dest_ip"]}, key=str)
        out = []
        for ip, port in pairs:
            address = ipaddress.ip_address(ip)
            net = ipaddress.ip_network(f"{ip}/{ROTATION[address.version]}", strict=False)
            near = {a for a, p in seen if p == port and ipaddress.ip_address(a) in net}
            out.append({"dest_ip": str(net) if len(near) > 1 else ip, **({"dest_port": port} if port else {})})
        return out
    fields = ("src_ip", "user") if rule_id in rules_mod.RULE_FUNCTIONS else FIELDS
    common = {}
    for field in fields:
        values = {fold(e[field]) if field == "user" else e[field] for e in events}
        if len(values) == 1 and None not in values and "" not in values:
            common[field] = values.pop()
    if "dest_port" in common and "dest_ip" not in common:
        del common["dest_port"]
    return [common] if common else []


def suggest(conn, host, period, gate):
    """Exceptions the pool's undecided entries call for, best supported first. Reads only; applies nothing.

    `verdict` is `suggested` when the logs show the activity as routine, or `check` with the reasons it is not
    safe to assume so. The person reviewing decides either way.
    """
    rows = [dict(r) for r in conn.execute(
        "SELECT l.*, r.name AS rule_name FROM learning_findings l LEFT JOIN rules r ON r.id = l.rule_id"
        " WHERE l.learning_id = ? AND l.status = 'pending' ORDER BY l.id DESC LIMIT 2000", (period["id"],))]
    if not rows:
        return [], 0
    events = _pool_events(conn, [r["id"] for r in rows])
    scope, scope_args = _scope(conn, host, gate)
    span = "ingested_at >= ? AND ingested_at < ?"
    span_args = [period["started_at"], period["end"]]
    seen = {}
    if any(r["rule_id"] == EGRESS_RULE for r in rows):
        types = rules_mod.EGRESS_TYPES
        seen = {(r[0], r[1]) for r in conn.execute(
            f"SELECT DISTINCT dest_ip, dest_port FROM events WHERE {scope} AND {span} AND dest_ip IS NOT NULL"
            f" AND event_type IN ({','.join('?' * len(types))})", (*scope_args, *span_args, *types))}
    groups, uncovered = {}, {}
    for r in rows:
        found = _candidates(r["rule_id"], events[r["id"]], seen)
        for conditions in found:
            key = (r["rule_id"], json.dumps(conditions, sort_keys=True))
            groups.setdefault(key, {"conditions": conditions, "rows": []})["rows"].append(r)
        if not found:
            uncovered.setdefault(r["rule_id"], []).append(r["id"])
    evidence, out = {}, []
    for (rule_id, key), group in sorted(groups.items(), key=lambda g: -len(g[1]["rows"]))[:SUGGESTION_LIMIT]:
        conditions, members = group["conditions"], group["rows"]
        compiled = _compile(conditions)
        covered = [e for r in members for e in events[r["id"]] if _matches(compiled, e)]
        logs = _log_support(conn, scope, scope_args, span, span_args, conditions, compiled)
        if rule_id not in evidence:
            evidence[rule_id] = _alert_evidence(conn, rule_id)
        verdicts = list(_covered_alerts(gate, host, conditions, evidence[rule_id]).values())
        true_positives = verdicts.count("true_positive")
        concerns = []
        listed = sorted({e["threat"] for e in covered if e["threat"]})
        if listed:
            concerns.append(f"on a threat list ({', '.join(listed)[:200]})")
        if true_positives:
            concerns.append(f"{true_positives} matching alert(s) were closed as true positive")
        if rule_id in ALWAYS_CHECK:
            concerns.append("this rule describes an attack that worked, not routine activity")
        outside = sorted({e["src_ip"] for e in covered if e["src_ip"] and _is_public(e["src_ip"])})
        if outside and rule_id != EGRESS_RULE:
            concerns.append(f"it comes from the internet ({', '.join(outside[:3])})")
        # Many events in one burst are still one occurrence, so the event count alone proves nothing.
        if logs["days"] < 2 and len(members) < 3:
            concerns.append("seen on one day only")
        baseline = rule_id in rules_mod.EXCEPTION_ENABLES_BASELINE
        if baseline:
            concerns.append("add this one as a tuning exception on the Rules page: it compares with the account's "
                            "own normal volume instead of hiding it")
        addresses = sorted({e["dest_ip" if rule_id == EGRESS_RULE else "src_ip"] or "" for e in covered} - {""})
        out.append({
            "key": f"{rule_id}:{key}", "rule_id": rule_id, "rule_name": members[0]["rule_name"] or rule_id,
            "conditions": conditions, "verdict": "check" if concerns else "suggested", "concerns": concerns,
            "available": not baseline, "true_positives": true_positives,
            "severity": members[0]["severity"], "findings": len(members),
            "finding_ids": sorted({r["id"] for r in members}),
            "events": logs["events"], "days": logs["days"],
            "first_seen": min(r["first_seen"] for r in members), "last_seen": max(r["last_seen"] for r in members),
            "addresses": addresses[:10], "addresses_omitted": max(0, len(addresses) - 10),
            "false_positives": verdicts.count("false_positive") + verdicts.count("benign")})
    out.sort(key=lambda s: (s["verdict"] != "suggested", -s["findings"], -s["events"], s["key"]))
    return out, max(0, len(groups) - SUGGESTION_LIMIT) + len(uncovered)


def _log_support(conn, scope, scope_args, span, span_args, conditions, compiled):
    """How often the endpoint's own logs show the same activity in the learning period, and on how many days."""
    where, args = [scope, span], [*scope_args, *span_args]
    networks = False
    for field, value in conditions.items():
        if field in ADDRESS_FIELDS and "/" in value:
            where.append(f"{field} IS NOT NULL")
            networks = True
        else:
            where.append(f"{field} = ?" + (" COLLATE NOCASE" if field == "user" else ""))
            args.append(value)
    addresses = [f for f in ADDRESS_FIELDS if f in conditions and "/" in conditions[f]]
    columns = ", ".join(["substr(ts, 1, 10) AS day", *addresses])
    total, days = 0, set()
    wanted = [c for c in compiled if c[0] in addresses]
    for r in conn.execute(f"SELECT {columns}, COUNT(*) AS n FROM events WHERE {' AND '.join(where)}"
                          f" GROUP BY {', '.join(['day', *addresses])}", args):
        if networks and not _matches(wanted, dict(r)):
            continue
        total += r["n"]
        days.add(r["day"])
    return {"events": total, "days": len(days)}


# --- Reading ----------------------------------------------------------------------------------------

_SOURCE_STATE = {"healthy": "reporting", "learning": "new", "late": "late", "silent": "silent"}
_KINDS = (("web", ("nginx", "apache", "httpd", "caddy", "iis", "haproxy")),
          ("firewall", ("firewall", "pfsense", "opnsense", "fortigate", "router")),
          ("windows", ("windows", "winlog", "sysmon")))


def _kind(names):
    text = " ".join(fold(n) for n in names)
    return next((kind for kind, words in _KINDS if any(w in text for w in words)), "server")


def _inventory(conn, now):
    """Every endpoint with its log sources, from stored events."""
    gate, now_s = Gate(conn), sources_mod._epoch(now)
    windows = sources_mod._window_epochs(conn)
    found = {}
    for p in sources_mod._folded_pairs(sources_mod._pairs(conn, since=sources_mod.iso_from(now_s - 86400))):
        arrivals = sources_mod._merged_arrivals(conn, p["members"])
        verdict = sources_mod.judge([sources_mod._epoch(a["ingested_at"]) for a in arrivals],
                                    sources_mod._epoch(p["first_seen"]), now_s,
                                    sources_mod._windows_for(windows, p["source"], p["host"] or ""))
        source, host = p["members"][-1]
        key = fold(host) if host else gate.endpoint({"host": None, "source": source})
        item = found.setdefault(key, {"host": None, "sources": []})
        if host:
            item["host"] = host
        item["sources"].append({
            "source": source, "assigned": host is None and key is not None,
            "state": _SOURCE_STATE[verdict["status"]], "why": "; ".join(verdict["reasons"]),
            "first_seen": p["first_seen"], "last_seen": p["last_seen"], "events_24h": p["events_24h"],
            "events": p["events"], "synthetic": all(a["synthetic"] for a in arrivals)})
    unassigned = found.pop(None, None)
    _add_offline(conn, found)
    return found, (unassigned["sources"] if unassigned else [])


def _summary(key, item, periods, now):
    sources = sorted(item["sources"], key=lambda s: s["source"])
    states = {s["state"] for s in sources}
    period = periods[-1] if periods else None
    state = ("offline" if "offline" in states and not states & {"new", "reporting"}
             else "silent" if states == {"silent"} else "late" if states & {"silent", "late"}
             else "new" if states == {"new"} else "reporting")
    return {"host": item["host"] or key, "kind": _kind([s["source"] for s in sources]), "state": state,
            "first_seen": min(s["first_seen"] for s in sources), "last_seen": max(s["last_seen"] for s in sources),
            "events_24h": sum(s["events_24h"] for s in sources), "events": sum(s["events"] for s in sources),
            "synthetic": all(s["synthetic"] for s in sources), "sources": sources,
            "stage": _stage(period, now), "learned": any(p["ready_at"] for p in periods), "learning": period}


def _by_host(rows):
    out = {}
    for r in rows:
        out.setdefault(fold(r["host"]), []).append(r)
    return out


def _counts(conn, table, where="1", args=()):
    return {fold(r[0]): r[1] for r in conn.execute(
        f"SELECT host, COUNT(*) FROM {table} WHERE {where} GROUP BY host COLLATE NOCASE", args)}


def _mutes(conn, table):
    """The endpoints whose alerts of one kind (a mute table) are off now, each with since when and who."""
    return {fold(r["host"]): {"since": r["started_at"], "by": r["started_by"]} for r in conn.execute(
        f"SELECT host, started_at, started_by FROM {table} WHERE ended_at IS NULL")}


def overview(conn):
    """GET /api/endpoints: every endpoint, those reporting now first."""
    now = now_iso()
    found, unassigned = _inventory(conn, now)
    periods = _by_host(_periods(conn))
    pending = _counts(conn, "learning_findings", "status = 'pending' AND learning_id IN"
                      " (SELECT MAX(id) FROM endpoint_learning WHERE category = 'findings' GROUP BY host COLLATE NOCASE)")
    exceptions = _counts(conn, "endpoint_exceptions", "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", (now,))
    silence, egress = _mutes(conn, "endpoint_silence_mutes"), _mutes(conn, "endpoint_egress_mutes")
    rows = [{**_summary(k, item, periods.get(k, []), now), "exceptions": exceptions.get(k, 0),
             "silence_mute": silence.get(k), "egress_mute": egress.get(k)} for k, item in found.items()]
    for row in rows:
        row["pool_pending"] = 0 if row["stage"] == "ready" else pending.get(fold(row["host"]), 0)
    order = {"reporting": 0, "new": 0, "late": 1, "silent": 2, "offline": 3}
    rows.sort(key=lambda r: (r["synthetic"], order[r["state"]], fold(r["host"])))
    return {"checked_at": now, "endpoints": rows, "unassigned": unassigned,
            "summary": {s: sum(r["stage"] == s for r in rows) for s in ("monitoring", "learning", "review", "ready")},
            "learning_days": {"default": DEFAULT_LEARN_DAYS, "max": MAX_LEARN_DAYS}}


def _exception_row(row, now):
    item = dict(row)
    item["conditions"] = json.loads(item["conditions"])
    item["active"] = item["revoked_at"] is None and (item["expires_at"] is None or item["expires_at"] > now)
    return item


def _known_host(conn, host):
    if not isinstance(host, str) or not 0 < len(host) <= 255:
        raise EndpointError("host must name an endpoint")
    row = conn.execute("SELECT host FROM events WHERE host = ? COLLATE NOCASE ORDER BY ts DESC LIMIT 1", (host,)).fetchone()
    if row is None:
        row = conn.execute("SELECT host FROM endpoint_history WHERE host = ? ORDER BY last_seen DESC LIMIT 1",
                           (host,)).fetchone()
    if row is None:
        raise EndpointError(f"no endpoint named {host!r} has sent logs", 404)
    return row["host"]


def _audit_summary(conn, scope, args, now):
    """What the endpoint's audit log reported: operations of the last 24 hours, and the newest audit events."""
    where = f"{scope} AND audit_id IS NOT NULL"
    since = iso(parse_iso(now) - timedelta(days=1))
    operations = [dict(r) for r in conn.execute(
        "SELECT operation, category, COUNT(*) AS events, COALESCE(SUM(outcome = 'failure'), 0) AS failed"
        f" FROM events WHERE {where} AND ts >= ? GROUP BY operation, category"
        " ORDER BY events DESC, operation, category LIMIT 50", (*args, since))]
    recent = [dict(r) for r in conn.execute(
        "SELECT id, ts, source, severity, outcome, user, effective_user, category, operation, audit_key,"
        f" file_path, cmdline, exe FROM events WHERE {where} ORDER BY ts DESC, id DESC LIMIT ?",
        (*args, RECENT_EVENTS))]
    return {"operations": operations, "recent_events": recent}


def detail(conn, host):
    """GET /api/endpoints?host=: one endpoint, its latest logs, learning pool, suggestions and exceptions."""
    host, now = _known_host(conn, host), now_iso()
    key = fold(host)
    found, _ = _inventory(conn, now)
    periods = _by_host(_periods(conn)).get(key, [])
    out = _summary(key, found[key], periods, now)
    out["silence_mute"] = _mutes(conn, "endpoint_silence_mutes").get(key)
    out["egress_mute"] = _mutes(conn, "endpoint_egress_mutes").get(key)
    gate = Gate(conn)
    scope, args = _scope(conn, host, gate)
    out["recent_events"] = [dict(r) for r in conn.execute(
        "SELECT id, ts, source, host, event_type, severity, user, src_ip, dest_ip, dest_port, message, synthetic"
        f" FROM events WHERE {scope} ORDER BY ts DESC, id DESC LIMIT ?", (*args, RECENT_EVENTS))]
    out["audit"] = _audit_summary(conn, scope, args, now)
    out["exceptions"] = [_exception_row(r, now) for r in conn.execute(
        "SELECT x.*, r.name AS rule_name FROM endpoint_exceptions x LEFT JOIN rules r ON r.id = x.rule_id"
        " WHERE x.host = ? COLLATE NOCASE ORDER BY x.id DESC LIMIT 200", (host,))]
    period = out["learning"]
    pool, counts = [], {"pending": 0, "excepted": 0, "alerted": 0, "removed": 0}
    if period and out["stage"] != "ready":   # marking the endpoint ready empties the pool
        counts.update((r[0], r[1]) for r in conn.execute(
            "SELECT status, COUNT(*) FROM learning_findings WHERE learning_id = ? GROUP BY status", (period["id"],)))
        pool = [dict(r) for r in conn.execute(
            "SELECT l.*, r.name AS rule_name FROM learning_findings l LEFT JOIN rules r ON r.id = l.rule_id"
            " WHERE l.learning_id = ? AND l.status != 'removed' ORDER BY l.status != 'pending', l.last_seen DESC, l.id DESC LIMIT ?",
            (period["id"], POOL_LIMIT))]
        events = _pool_events(conn, [r["id"] for r in pool])
        for r in pool:
            r["threat"] = sorted({e["threat"] for e in events[r["id"]] if e["threat"]})
    out.update(pool=pool, pool_counts=counts, pool_omitted=max(0, sum(counts.values()) - counts["removed"] - len(pool)))
    # The engine reads the pool once learning has ended. Until then the picture is incomplete.
    out["suggestions"], out["suggestions_omitted"] = (
        suggest(conn, host, period, gate) if out["stage"] == "review" else ([], 0))
    out["rules"] = [dict(r) for r in conn.execute("SELECT id, name FROM rules WHERE enabled = 1 ORDER BY name")
                    if r["id"] not in (*NEVER_LEARNED, *rules_mod.EXCEPTION_ENABLES_BASELINE)]
    out["limits"] = {"learning_days": MAX_LEARN_DAYS, "learning_default": DEFAULT_LEARN_DAYS,
                     "exception_days": MAX_EXCEPTION_DAYS}
    return out


# --- Changing (admins) --------------------------------------------------------------------------------

def _days(value, default, high, name):
    value = default if value is None else value
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= high:
        raise EndpointError(f"{name} must be a whole number between 1 and {high}")
    return value


def _reason(value):
    if not isinstance(value, str) or not 5 <= len(value.strip()) <= 2000:
        raise EndpointError("a reason of 5-2000 characters is required")
    return value.strip()


def _terms(reason, days):
    # days 0 or absent means the exception never expires (NULL expires_at); otherwise a dated expiry.
    if days is None or days == "" or (type(days) is int and days == 0):
        days = None
    elif isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_EXCEPTION_DAYS:
        raise EndpointError(f"expiry in days must be a whole number between 1 and "
                            f"{MAX_EXCEPTION_DAYS}, or 0 for no expiry")
    return _reason(reason), days


def _expiry(now, days):
    """The expires_at value for an exception approved at `now`: None when it never expires."""
    return None if days is None else iso(parse_iso(now) + timedelta(days=days))


def set_silence_mute(conn, host, muted, actor):
    """Turn "Log source went silent" alerts off or back on for one endpoint.

    Quiet time while they are off never counts, so turning them on again raises nothing for the shutdown.
    An endpoint that is still quiet then alerts once it passes the silent threshold from that moment.
    """
    return _set_mute(conn, host, muted, actor, "endpoint_silence_mutes", "silent alerts", "endpoint_silence")


def set_egress_mute(conn, host, muted, actor):
    """Pause "Server reached a new external destination" alerts for one endpoint, or turn them back on.

    Logs are still stored. A destination first reached while paused never raises an alert, also after
    alerts are on again: it is part of the connection history by then.
    """
    return _set_mute(conn, host, muted, actor, "endpoint_egress_mutes", "new external host alerts", "endpoint_egress")


def _set_mute(conn, host, muted, actor, table, what, action):
    if not isinstance(muted, bool):
        raise EndpointError("muted must be true or false")
    with transaction(conn):
        host, now = _known_host(conn, host), now_iso()
        if muted == (fold(host) in _mutes(conn, table)):
            raise EndpointError(f"{what} for {host} are already {'off' if muted else 'on'}", 409)
        if muted:
            conn.execute(f"INSERT INTO {table}(host, started_at, started_by) VALUES (?,?,?)", (host, now, actor))
        else:
            conn.execute(f"UPDATE {table} SET ended_at = ?, ended_by = ?"
                         " WHERE host = ? COLLATE NOCASE AND ended_at IS NULL", (now, actor, host))
        audit(conn, actor, f"{action}_{'muted' if muted else 'unmuted'}", host, {})
    return {"host": host, "muted": muted}


def start_learning(conn, host, days, actor, category="findings"):
    """Hold this endpoint's findings in the learning pool, from events received now until the period ends."""
    days = _days(days, DEFAULT_LEARN_DAYS, MAX_LEARN_DAYS, "days")
    if category not in ("findings", "process"):
        raise EndpointError("category must be findings or process")
    with transaction(conn):
        host, now = _known_host(conn, host), now_iso()
        last = (_by_host(_periods(conn, category)).get(fold(host)) or [None])[-1]
        if _stage(last, now) == "learning":
            raise EndpointError(f"{host} is already learning", 409)
        ends = iso(parse_iso(now) + timedelta(days=days))
        learning_id = conn.execute("INSERT INTO endpoint_learning(host, started_at, started_by, ends_at, category)"
                                   " VALUES (?,?,?,?,?)", (host, now, actor, ends, category)).lastrowid
        audit(conn, actor, "endpoint_learning_started", host,
              {"id": learning_id, "ends_at": ends, "category": category})
    return {"id": learning_id, "host": host, "stage": "learning", "ends_at": ends}


def _period(conn, learning_id, category="findings"):
    row = next((p for p in _periods(conn, category) if p["id"] == learning_id), None)
    if row is None:
        raise EndpointError("learning period not found", 404)
    return row


def finish_learning(conn, learning_id, actor):
    """End learning now. Activity received from here on alerts again; the pool is ready to review."""
    with transaction(conn):
        period, now = _period(conn, learning_id, None), now_iso()
        if _stage(period, now) != "learning":
            raise EndpointError("learning has already ended", 409)
        conn.execute("UPDATE endpoint_learning SET finished_at = ?, finished_by = ? WHERE id = ?", (now, actor, learning_id))
        audit(conn, actor, "endpoint_learning_finished", period["host"], {"id": learning_id})
    return {"id": learning_id, "host": period["host"], "stage": "review"}


def remove_findings(conn, host, finding_ids, actor):
    """Take entries out of the learning pool without an exception. The rule alerts if it fires again."""
    if not isinstance(finding_ids, list) or not 0 < len(finding_ids) <= MAX_REMOVED_PER_REQUEST \
            or any(isinstance(i, bool) or not isinstance(i, int) for i in finding_ids):
        raise EndpointError(f"finding_ids must be a list of 1-{MAX_REMOVED_PER_REQUEST} pool entry ids")
    with transaction(conn):
        host, removed = _known_host(conn, host), []
        for i in sorted(set(finding_ids)):
            if conn.execute("UPDATE learning_findings SET status = 'removed' WHERE id = ? AND status = 'pending'"
                            " AND host = ? COLLATE NOCASE", (i, host)).rowcount:
                removed.append(i)
        if not removed:
            raise EndpointError("these entries are no longer waiting for a decision", 409)
        audit(conn, actor, "learning_findings_removed", host, {"count": len(removed), "ids": removed[:50]})
    return {"host": host, "removed": len(removed)}


def mark_ready(conn, learning_id, actor):
    """Finish the review. Entries without a decision leave the pool and alert if the rule fires again."""
    with transaction(conn):
        period, now = _period(conn, learning_id), now_iso()
        stage = _stage(period, now)
        if stage == "learning":
            raise EndpointError("finish learning before marking the endpoint ready", 409)
        if stage == "ready":
            raise EndpointError("the endpoint is already marked ready", 409)
        if _by_host(_periods(conn))[fold(period["host"])][-1]["id"] != learning_id:
            raise EndpointError("a newer learning period has started for this endpoint", 409)
        pending = conn.execute("UPDATE learning_findings SET status = 'removed' WHERE learning_id = ?"
                               " AND status = 'pending'", (learning_id,)).rowcount
        conn.execute("UPDATE endpoint_learning SET ready_at = ?, ready_by = ? WHERE id = ?", (now, actor, learning_id))
        audit(conn, actor, "endpoint_ready", period["host"], {"id": learning_id, "undecided": pending})
    return {"id": learning_id, "host": period["host"], "stage": "ready", "undecided": pending}


def add_exceptions(conn, host, items, reason, days, origin, actor, acknowledge=False, until=None):
    """Create one or more exceptions for an endpoint, all or none.

    One that would hide an alert closed as true positive is refused until that is acknowledged.
    """
    reason, days = _terms(reason, days)
    if origin not in ("manual", "suggested"):
        raise EndpointError("origin must be manual or suggested")
    if not isinstance(items, list) or not 0 < len(items) <= MAX_EXCEPTIONS_PER_REQUEST:
        raise EndpointError(f"choose between 1 and {MAX_EXCEPTIONS_PER_REQUEST} exceptions")
    with transaction(conn):
        host, now = _known_host(conn, host), now_iso()
        gate, evidence, created, confirmed = Gate(conn), {}, [], {}
        active = {(r["rule_id"], r["conditions"]) for r in conn.execute(
            "SELECT rule_id, conditions FROM endpoint_exceptions WHERE host = ? COLLATE NOCASE"
            " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", (host, now))}
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("rule_id"), str):
                raise EndpointError("each exception needs a rule_id and conditions")
            rule_id, conditions = item["rule_id"], clean_conditions(item.get("conditions"))
            if conn.execute("SELECT 1 FROM rules WHERE id = ?", (rule_id,)).fetchone() is None:
                raise EndpointError(f"unknown rule {rule_id!r}", 404)
            if rule_id in NEVER_LEARNED:
                raise EndpointError("a silent source is excused with a maintenance window on the Health page")
            if rule_id in rules_mod.EXCEPTION_ENABLES_BASELINE:
                raise EndpointError(f"{rule_id} takes tuning exceptions on the Rules page")
            if not conditions:
                raise EndpointError("name at least one condition: an exception cannot switch off a whole rule")
            stored = json.dumps(conditions, sort_keys=True)
            if (rule_id, stored) in active:
                raise EndpointError(f"{host} already has this exception for {rule_id}", 409)
            active.add((rule_id, stored))
            if rule_id not in evidence:
                evidence[rule_id] = _alert_evidence(conn, rule_id)
            for alert_id, verdict in _covered_alerts(gate, host, conditions, evidence[rule_id]).items():
                if verdict == "true_positive":
                    confirmed[alert_id] = rule_id
            created.append((rule_id, stored))
        if confirmed and acknowledge is not True:
            shown = ", ".join(f"#{i}" for i in sorted(confirmed)[:10])
            raise EndpointError(f"this would hide activity you closed as true positive (alerts {shown}); "
                                "confirm it to continue", 409)
        expires = until or _expiry(now, days)   # `until`: a date carried over from replaced entries
        ids = []
        for rule_id, stored in created:
            ids.append(conn.execute(
                "INSERT INTO endpoint_exceptions(host, rule_id, conditions, reason, origin, created_at, created_by,"
                " expires_at) VALUES (?,?,?,?,?,?,?,?)",
                (host, rule_id, stored, reason, origin, now, actor, expires)).lastrowid)
            audit(conn, actor, "endpoint_exception_added", host,
                  {"id": ids[-1], "rule": rule_id, "conditions": json.loads(stored), "origin": origin, "reason": reason,
                   "expires_at": expires, "true_positives": sorted(i for i, r in confirmed.items() if r == rule_id)[:50]})
        _settle(conn, host)
    return {"host": host, "created": ids, "expires_at": expires}


def _alert_conditions(conn, alert_id, fields, owners):
    """The (host, conditions) pairs that cover all of an alert's evidence, or why there are none."""
    out = {}
    for e in conn.execute(
            "SELECT DISTINCT e.host, e.source, e.src_ip, e.user, e.dest_ip, e.dest_port FROM alert_events ae"
            " JOIN events e ON e.id = ae.event_id WHERE ae.alert_id = ?", (alert_id,)):
        host = e["host"]
        if not host:
            if e["source"] not in owners:
                owners[e["source"]] = source_owner(conn, e["source"])
            host = owners[e["source"]]
        if not host:
            return None, "its evidence names no endpoint"
        try:
            conditions = clean_conditions({f: e[f] for f in fields})
        except EndpointError as err:
            return None, str(err)
        if not conditions:
            return None, "its evidence has none of the chosen fields"
        out[(fold(host), json.dumps(conditions, sort_keys=True))] = (host, conditions)
        if len(out) > MAX_EXCEPTIONS_PER_REQUEST:
            return None, f"it needs more than {MAX_EXCEPTIONS_PER_REQUEST} exceptions"
    return (out, None) if out else (None, "it has no evidence left")


def _plan_from_alerts(conn, alert_ids, fields):
    """Distinct exceptions for the alerts. An alert is covered in full or skipped, never in part."""
    now, owners, plan, skipped, existing = now_iso(), {}, {}, [], set()
    active = {(fold(r["host"]), r["rule_id"], r["conditions"]) for r in conn.execute(
        "SELECT host, rule_id, conditions FROM endpoint_exceptions WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", (now,))}
    for alert_id in sorted(set(alert_ids)):
        alert = conn.execute("SELECT a.rule_id, r.name FROM alerts a LEFT JOIN rules r ON r.id = a.rule_id"
                             " WHERE a.id = ?", (alert_id,)).fetchone()
        rule_id = alert["rule_id"] if alert else None
        if alert is None:
            why = "it no longer exists"
        elif alert["name"] is None:
            why = "its rule no longer exists"
        elif rule_id in NEVER_LEARNED:
            why = "a silent source is excused with a maintenance window on the Health page"
        elif rule_id in rules_mod.EXCEPTION_ENABLES_BASELINE:
            why = f"{rule_id} takes tuning exceptions on the Rules page"
        else:
            pairs, why = _alert_conditions(conn, alert_id, fields, owners)
        if why:
            skipped.append({"alert_id": alert_id, "why": why})
            continue
        for (host_key, stored), (host, conditions) in pairs.items():
            key = (host_key, rule_id, stored)
            if key in active:
                existing.add(key)
                continue
            item = plan.setdefault(key, {"host": host, "rule_id": rule_id, "rule_name": alert["name"],
                                         "conditions": conditions, "alert_ids": []})
            item["alert_ids"].append(alert_id)
    return list(plan.values()), skipped, len(existing)


def add_exceptions_from_alerts(conn, alert_ids, fields, reason, days, actor, acknowledge=False, preview=False):
    """Exceptions for every selected alert's endpoint and rule, all or none. `preview` only reads."""
    if not isinstance(alert_ids, list) or not 0 < len(alert_ids) <= MAX_BULK_ALERTS \
            or any(isinstance(i, bool) or not isinstance(i, int) or not 0 < i < 2**63 for i in alert_ids):
        raise EndpointError(f"alert_ids must be a list of 1-{MAX_BULK_ALERTS} alert ids")
    if not isinstance(fields, list) or not fields or any(f not in FIELDS for f in fields):
        raise EndpointError(f"fields must be a list of any of {', '.join(FIELDS)}")
    if preview:
        plan, skipped, existing = _plan_from_alerts(conn, alert_ids, fields)
        gate, evidence, confirmed = Gate(conn), {}, set()
        for x in plan:
            if x["rule_id"] not in evidence:
                evidence[x["rule_id"]] = _alert_evidence(conn, x["rule_id"])
            covered = _covered_alerts(gate, x["host"], x["conditions"], evidence[x["rule_id"]])
            confirmed.update(i for i, verdict in covered.items() if verdict == "true_positive")
        return {"exceptions": plan, "skipped": skipped, "existing": existing, "true_positives": sorted(confirmed),
                "limit": MAX_EXCEPTIONS_PER_REQUEST,
                "limits": {"exception_days": MAX_EXCEPTION_DAYS}}
    reason = _reason(reason)
    from . import queries  # here, not at the top: queries is a reader of what this module writes
    with transaction(conn):
        plan, skipped, existing = _plan_from_alerts(conn, alert_ids, fields)
        if not plan:
            raise EndpointError("these alerts need no new exception", 409)
        if len(plan) > MAX_EXCEPTIONS_PER_REQUEST:
            raise EndpointError(f"this makes {len(plan)} exceptions, and {MAX_EXCEPTIONS_PER_REQUEST} is the most"
                                " at once; select fewer alerts or match fewer fields")
        hosts, noted, created = {}, {}, []
        for x in plan:
            hosts.setdefault(fold(x["host"]), []).append(x)
            for alert_id in x["alert_ids"]:
                noted.setdefault(alert_id, []).append(x)
        for items in hosts.values():
            created += add_exceptions(conn, items[0]["host"], items, reason, days, "manual", actor, acknowledge)["created"]
        for alert_id, items in noted.items():
            matched = "; ".join(f"{x['host']}: " + ", ".join(f"{k}={v}" for k, v in x["conditions"].items())
                                for x in items)
            queries.add_note(conn, alert_id, actor,
                             f"Added endpoint exceptions for rule {items[0]['rule_id']} ({matched}). Reason: {reason}"[:5000])
    return {"created": created, "alerts": len(noted), "skipped": skipped, "existing": existing}


def _plan_from_findings(conn, host, finding_ids, fields):
    """Distinct exceptions for waiting pool entries. An entry is covered in full or skipped, never in part."""
    now, plan, skipped, existing = now_iso(), {}, [], set()
    active = {(r["rule_id"], r["conditions"]) for r in conn.execute(
        "SELECT rule_id, conditions FROM endpoint_exceptions WHERE host = ? COLLATE NOCASE"
        " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", (host, now))}
    ids = sorted(set(finding_ids))
    events = _pool_events(conn, ids)
    for finding_id in ids:
        row = conn.execute("SELECT l.rule_id, l.title, r.name FROM learning_findings l LEFT JOIN rules r"
                           " ON r.id = l.rule_id WHERE l.id = ? AND l.status = 'pending' AND l.host = ? COLLATE NOCASE",
                           (finding_id, host)).fetchone()
        rule_id, pairs, why = row["rule_id"] if row else None, {}, None
        if row is None:
            why = "it is no longer waiting for a decision"
        elif row["name"] is None:
            why = "its rule no longer exists"
        elif rule_id in NEVER_LEARNED:
            why = "a silent source is excused with a maintenance window on the Health page"
        elif rule_id in rules_mod.EXCEPTION_ENABLES_BASELINE:
            why = f"{rule_id} takes tuning exceptions on the Rules page"
        else:
            for e in events[finding_id]:
                try:
                    conditions = clean_conditions({f: e[f] for f in fields})
                except EndpointError as err:
                    why = str(err)
                    break
                if not conditions:
                    why = "its evidence has none of the chosen fields"
                    break
                pairs[json.dumps(conditions, sort_keys=True)] = conditions
            if not why and not pairs:
                why = "it has no evidence left"
            if not why and len(pairs) > MAX_EXCEPTIONS_PER_REQUEST:
                why = f"it needs more than {MAX_EXCEPTIONS_PER_REQUEST} exceptions"
        if why:
            skipped.append({"finding_id": finding_id, "title": row["title"] if row else None, "why": why})
            continue
        for stored, conditions in pairs.items():
            if (rule_id, stored) in active:
                existing.add((rule_id, stored))
                continue
            item = plan.setdefault((rule_id, stored), {"host": host, "rule_id": rule_id, "rule_name": row["name"],
                                                       "conditions": conditions, "finding_ids": []})
            item["finding_ids"].append(finding_id)
    return list(plan.values()), skipped, len(existing)


def add_exceptions_from_findings(conn, host, finding_ids, fields, reason, days, actor, acknowledge=False,
                                 preview=False):
    """Approve several pool entries: exceptions from their evidence, all or none. `preview` only reads."""
    if not isinstance(finding_ids, list) or not 0 < len(finding_ids) <= POOL_LIMIT \
            or any(isinstance(i, bool) or not isinstance(i, int) or not 0 < i < 2**63 for i in finding_ids):
        raise EndpointError(f"finding_ids must be a list of 1-{POOL_LIMIT} pool entry ids")
    if not isinstance(fields, list) or not fields or any(f not in FIELDS for f in fields):
        raise EndpointError(f"fields must be a list of any of {', '.join(FIELDS)}")
    if preview:
        host = _known_host(conn, host)
        plan, skipped, existing = _plan_from_findings(conn, host, finding_ids, fields)
        gate, evidence, confirmed = Gate(conn), {}, set()
        for x in plan:
            if x["rule_id"] not in evidence:
                evidence[x["rule_id"]] = _alert_evidence(conn, x["rule_id"])
            covered = _covered_alerts(gate, host, x["conditions"], evidence[x["rule_id"]])
            confirmed.update(i for i, verdict in covered.items() if verdict == "true_positive")
        return {"exceptions": plan, "skipped": skipped, "existing": existing, "true_positives": sorted(confirmed),
                "limit": MAX_EXCEPTIONS_PER_REQUEST, "limits": {"exception_days": MAX_EXCEPTION_DAYS}}
    reason = _reason(reason)
    with transaction(conn):
        host = _known_host(conn, host)
        plan, skipped, existing = _plan_from_findings(conn, host, finding_ids, fields)
        if not plan:
            raise EndpointError("these entries need no new exception", 409)
        if len(plan) > MAX_EXCEPTIONS_PER_REQUEST:
            raise EndpointError(f"this makes {len(plan)} exceptions, and {MAX_EXCEPTIONS_PER_REQUEST} is the most"
                                " at once; select fewer entries or match fewer fields")
        created = add_exceptions(conn, host, plan, reason, days, "manual", actor, acknowledge)["created"]
    return {"created": created, "findings": len({i for x in plan for i in x["finding_ids"]}),
            "skipped": skipped, "existing": existing}


def _plan_normalization(conn, host):
    """(merges, active count). Entries are merged only when they differ in nothing but a single IPv4 destination."""
    rows = conn.execute(
        "SELECT x.*, r.name AS rule_name FROM endpoint_exceptions x LEFT JOIN rules r ON r.id = x.rule_id"
        " WHERE x.host = ? COLLATE NOCASE AND x.revoked_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > ?)"
        " ORDER BY x.id", (host, now_iso())).fetchall()
    groups = {}
    held = {(r["rule_id"], json.dumps(json.loads(r["conditions"]), sort_keys=True)) for r in rows}
    for row in rows:
        conditions = json.loads(row["conditions"])
        address = conditions.pop("dest_ip", None)
        net = _network(address) if address else None
        if net is None or net.version != 4 or net.num_addresses != 1:
            continue
        key = (row["rule_id"], json.dumps(conditions, sort_keys=True))
        groups.setdefault(key, {})[str(net.network_address)] = row
    merges = []
    for (rule_id, rest), entries in groups.items():
        for net, members in ip_normalize.normalize(entries):
            # A subnet already listed, with its addresses kept beside it, is not suggested again.
            if len(members) < 2 or (rule_id, json.dumps({**json.loads(rest), "dest_ip": str(net)}, sort_keys=True)) in held:
                continue
            replaced = [entries[m] for m in members]
            dates = [r["expires_at"] for r in replaced if r["expires_at"]]
            merges.append({
                "ids": sorted(r["id"] for r in replaced), "rule_id": rule_id, "rule_name": replaced[0]["rule_name"],
                "conditions": {**json.loads(rest), "dest_ip": str(net)},
                "replaces": [{"id": r["id"], "dest_ip": m, "expires_at": r["expires_at"], "reason": r["reason"]}
                             for m, r in zip(members, replaced)],
                "extra_addresses": net.num_addresses - len(members),
                # The earliest date wins, so merging never lengthens an approval.
                "expires_at": min(dates) if dates else None,
                "expiry_differs": len({r["expires_at"] for r in replaced}) > 1})
    merges.sort(key=lambda m: ipaddress.ip_network(m["conditions"]["dest_ip"]))
    return merges, len(rows)


def normalize_exceptions(conn, host, merges, reason, actor, acknowledge=False, preview=False, remove=True):
    """Add the subnets that hold single-address exceptions, all or none. `preview` only reads.

    `remove` ends the entries each subnet replaces; without it they stay as they are.

    `merges` names each approved suggestion by the ids it replaces. The subnet is worked out here, never taken
    from the caller.
    """
    if preview:
        host = _known_host(conn, host)
        plan, active = _plan_normalization(conn, host)
        gate, evidence = Gate(conn), {}
        for x in plan:
            if x["rule_id"] not in evidence:
                evidence[x["rule_id"]] = _alert_evidence(conn, x["rule_id"])
            covered = _covered_alerts(gate, host, x["conditions"], evidence[x["rule_id"]])
            x["true_positives"] = sorted(i for i, verdict in covered.items() if verdict == "true_positive")
        return {"host": host, "merges": plan, "active": active}
    reason = _reason(reason)
    if not isinstance(merges, list) or not 0 < len(merges) <= MAX_EXCEPTIONS_PER_REQUEST or any(
            not isinstance(ids, list) or not ids or any(type(i) is not int for i in ids) for ids in merges):
        raise EndpointError("merges must list the ids each approved suggestion replaces")
    with transaction(conn):
        host, now = _known_host(conn, host), now_iso()
        planned = {tuple(x["ids"]): x for x in _plan_normalization(conn, host)[0]}
        wanted = sorted({tuple(sorted(ids)) for ids in merges})
        if any(ids not in planned for ids in wanted):
            raise EndpointError("the whitelist has changed since these suggestions were made; open them again", 409)
        created, removed = [], 0
        for ids in wanted:
            x = planned[ids]
            for old in x["replaces"] if remove else []:
                conn.execute("UPDATE endpoint_exceptions SET revoked_at = ?, revoked_by = ? WHERE id = ?",
                             (now, actor, old["id"]))
                audit(conn, actor, "endpoint_exception_removed", host,
                      {"id": old["id"], "rule": x["rule_id"], "conditions": {**x["conditions"], "dest_ip": old["dest_ip"]},
                       "normalized_into": x["conditions"]["dest_ip"]})
                removed += 1
            note = f"{reason} ({'replaces' if remove else 'covers'} {', '.join(r['dest_ip'] for r in x['replaces'])})"[:2000]
            created += add_exceptions(conn, host, [x], note, None, "suggested", actor, acknowledge,
                                      until=x["expires_at"])["created"]
    return {"host": host, "created": created, "removed": removed}


def revoke_exception(conn, exception_id, actor):
    """End an exception. The row stays as history; the activity alerts again from the next detection run."""
    with transaction(conn):
        row = conn.execute("SELECT * FROM endpoint_exceptions WHERE id = ?", (exception_id,)).fetchone()
        if row is None:
            raise EndpointError("exception not found", 404)
        if row["revoked_at"]:
            raise EndpointError("the exception was already removed", 409)
        conn.execute("UPDATE endpoint_exceptions SET revoked_at = ?, revoked_by = ? WHERE id = ?",
                     (now_iso(), actor, exception_id))
        audit(conn, actor, "endpoint_exception_removed", row["host"],
              {"id": exception_id, "rule": row["rule_id"], "conditions": json.loads(row["conditions"])})
        _settle(conn, row["host"])
    return {"id": exception_id, "host": row["host"]}
