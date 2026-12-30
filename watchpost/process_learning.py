"""Process behaviour learning, and the filter that drops approved process executions before they are stored.

Learning uses the endpoint learning periods (endpoints.py) with category `process`. While one runs, the process
executions a server sends are stored as usual and also counted as patterns. Learning never drops anything. After
it ends an admin approves or rejects patterns, and an approved one becomes a process exception.

`Screen` is the filter. engine.store_batch builds one for each batch: it reads the active exceptions once, so an
event costs a dictionary lookup and no query, and a change takes effect with the next batch.

An event is dropped only when all of these hold. Anything unclear is stored.
- It is a native `auditd` upload made with an API token, from the source `<host>-audit`.
- The audit event is complete and successful, has the key `wp_exec` alone, and is not on a threat list.
- `never_reason` finds nothing against it.
- An active exception matches the executable, every argument and the rest of its conditions.
- For a command the table always keeps: it is a recognised health check (health_checks.py), and the exception was
  learned on this server and names the same parent.
- No enabled Sigma rule or promoted search matches it.
"""

import hashlib
import json
import posixpath
import threading
from collections import OrderedDict
from datetime import timedelta

from . import auditd, endpoints, health_checks, process_groups, recommendations, search_rules, sigma
from .db import audit, iso, now_iso, parse_iso, transaction
from .endpoints import EndpointError, fold

CATEGORY = "process"
# Exact values an exception compares. exe and args are always required.
FIELDS = ("exe", "args", "uid", "euid", "auid", "cwd", "subject", "comm", "parent")
UNSEEN_PARENT = "the parent program was not seen, so it cannot be recognised as a health check"
OTHER_PARENT = "it was also started by a parent that a health check does not have"
NUMBERS = ("uid", "euid", "auid")
PATTERN_LIMIT = 2000       # patterns kept per server: arguments that change every run must not grow the table
SHOWN = 300
DROPPED_KEYS = 20000
ARGS_LIMIT = 4000
# Anyone who can write here can change what a program name means.
WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/", "/proc/", "/memfd:")
# What these do depends on files, input or the environment, which the arguments do not show.
INTERPRETERS = ("sh", "bash", "dash", "zsh", "ksh", "busybox", "env", "python", "perl", "ruby", "node", "php", "lua",
                "awk", "gawk", "xargs", "find", "curl", "wget", "nc", "ncat", "socat", "ssh", "docker", "podman",
                "kubectl", "nsenter", "timeout", "nohup")
_TYPES = {"SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE", "BPRM_FCAPS"}

# Keys of events dropped lately, so that a record of one that arrives in a later batch is dropped with it.
_recent = OrderedDict()
_recent_lock = threading.Lock()


# --- Reading one execution --------------------------------------------------------------------

def facts(event):
    """What identifies the execution in a stored-form audit event, or None when the records do not show it whole.

    Read from the redacted raw records, so nothing here holds more than the database would.
    """
    raw = event.get("raw") or ""
    if event.get("partial") or len(raw) >= auditd.RAW_LIMIT:
        return None
    records = {}
    for line in raw.split("\n"):
        record = auditd.parse_line(line)
        if record is None or record.type not in _TYPES:
            return None
        records.setdefault(record.type, []).append(record)
    # A second SYSCALL or CWD under one serial number means two events were run together.
    if any(len(records.get(t, ())) != 1 for t in ("SYSCALL", "CWD", "PROCTITLE")) or not records.get("EXECVE"):
        return None
    given = {}
    for record in records["EXECVE"]:
        given.update(record.raw_fields)
    argc = auditd._number(given.get("argc"))
    # Exactly a0 .. a(argc-1): a long argument split into pieces, or a cut record, is not compared.
    if argc is None or argc < 1 or set(given) - {"argc"} != {f"a{i}" for i in range(argc)}:
        return None
    syscall = records["SYSCALL"][0]
    return {
        "exe": event.get("exe"), "args": auditd._execve_args(records["EXECVE"]), "comm": event.get("comm"),
        "uid": event.get("uid"), "euid": event.get("euid"), "auid": event.get("auid"), "cwd": event.get("cwd"),
        "subject": syscall.get("subj"), "tty": event.get("tty"),
        "paths": [(r.get("ouid"), r.get("mode"), r.get("nametype")) for r in records.get("PATH", ())],
    }


def _command(args):
    """The argument list as an event's `cmdline` holds it, to look an exception up without reading the records."""
    return auditd._quote(args)[:2000]


def _writable(value):
    return value.startswith(WRITABLE) or posixpath.normpath(value).startswith(WRITABLE)


def never_reason(event, f):
    """Why this execution is never suppressed, or None."""
    if event.get("outcome") != "success" or event.get("exit_code") != 0:
        return "it failed"
    if event.get("audit_key") != "wp_exec" or event.get("severity") != "info":
        return "it matched a watched audit key"
    if event.get("category") != "process":
        return "sudo and su are always kept"
    kept = recommendations.keep_reason(f["exe"], f["args"])
    if kept:
        step = health_checks.step(f["exe"], f["args"])
        if not step or not health_checks.context_ok(f["uid"], f["euid"], f["auid"], f["subject"], f["tty"],
                                                    event.get("outcome")):
            return kept
        if f.get("parent") not in step[1]:
            return OTHER_PARENT if f.get("parent") else UNSEEN_PARENT
    if event.get("threat"):
        return "it is on a threat list"
    exe = f["exe"] or ""
    if not exe.startswith("/") or "(deleted)" in exe or _writable(exe):
        return "the program is in a place that users can write to, or was deleted"
    if any(a.startswith("/") and _writable(a) for a in f["args"]):
        return "an argument points to a place that users can write to"
    if f["tty"]:
        return "it was run from a terminal"
    shown = " ".join(f["args"])
    if "[REDACTED]" in shown:
        return "it holds a secret, so different commands would look the same"
    if "\ufffd" in shown + exe + (f["cwd"] or ""):
        return "it holds bytes that are not text"
    if len(shown) > ARGS_LIMIT:
        return "its arguments are too long to compare"
    files = [(owner, mode) for owner, mode, kind in f["paths"] if kind != "PARENT"]
    if not files:
        return "the records do not say who owns the program file"
    for owner, mode in files:
        bits = auditd._number(mode, 8)
        # A symbolic link (/bin/sh -> dash) always shows 0777, which says nothing; only its owner counts.
        link = bits is not None and bits & 0o170000 == 0o120000
        if owner != "0" or bits is None or (bits & 0o022 and not link):
            return "the program file is not owned by root alone"
    return None


def _merge_blocked(old, new):
    """Why a pattern is blocked after another sighting. Another parent is remembered; a missing one says nothing."""
    if OTHER_PARENT in (old, new):
        return OTHER_PARENT
    return old if new == UNSEEN_PARENT else new


def _health_command(event):
    return (event.get("cmdline") or "").startswith(("/bin/sh -c pg_isready", '/bin/sh -c "pg_isready'))


def _docker_exec(event):
    """A successful `runc exec` as Docker's containerd runs it."""
    command = f"{event.get('cmdline') or ''} "
    return (event.get("outcome") == "success" and event.get("exe") in ("/usr/sbin/runc", "/usr/bin/runc")
            and event.get("pid") is not None and event.get("ppid") is not None
            and all(part in command for part in (" --root /var/run/docker/runtime-runc/moby ", " exec ",
                                                 " --process /tmp/runc-process", " --detach ")))


def _health_shell(event, parent):
    """Whether this execution is the shell of a health check, started as one is."""
    if not _health_command(event):
        return False
    f = facts(event)
    return f is not None and health_checks.recognised(
        f["exe"], f["args"], parent, f["uid"], f["euid"], f["auid"], f["subject"], f["tty"], event.get("outcome"))


def _inner_step(event):
    """Whether this is pg_isready or its wrapper, which a health check's shell starts."""
    exe = event.get("exe") or ""
    return exe.endswith("/pg_isready") or (exe == "/usr/bin/perl"
                                           and "/usr/bin/pg_isready" in (event.get("cmdline") or ""))


def _health_parent(pattern):
    """The parent a learned health check must keep having, or None when the pattern is not one."""
    parent = pattern.get("parent_exe")
    return parent if health_checks.recognised(
        pattern["exe"], pattern["args"], parent, pattern["uid"], pattern["euid"], pattern["auid"],
        pattern["subject"], False, pattern["outcome"]) else None


def _is_execution(event):
    return event.get("syscall") in ("execve", "execveat") and event.get("event_type") == "process_start"


def _signature(sender, f, outcome):
    values = [sender, *[f[k] for k in ("exe", "args", "uid", "euid", "auid", "cwd", "subject")], outcome]
    return hashlib.sha256(json.dumps(values).encode("utf-8", "surrogatepass")).hexdigest()


def _custom_matchers(conn):
    """[(rule name, event -> bool)] for the enabled Sigma rules and promoted searches."""
    out = []
    for row in conn.execute("SELECT id, name, params FROM rules WHERE enabled = 1"):
        try:
            if sigma.is_sigma(row["id"]):
                out.append((row["name"], sigma._Compiled(json.loads(row["params"])).matches))
            elif search_rules.is_search(row["id"]):
                out.append((row["name"], search_rules.matcher(json.loads(row["params"])["terms"])))
        except Exception:
            out.append((row["name"], lambda event: True))   # a rule that cannot be read keeps everything
    return out


def _rule_matching(matchers, event):
    for name, matches in matchers:
        try:
            if matches(event):
                return name
        except Exception:
            return name
    return None


# --- The filter -------------------------------------------------------------------------------

class Screen:
    """Learns from and filters one batch. Call inside the ingest transaction; `committed` after it."""

    def __init__(self, conn, source, fmt, submitted_by, synthetic):
        self.dropped_keys, self.suppressed = set(), 0
        self.conn, self.sender = conn, submitted_by or ""
        self.host = auditd.source_host(source or "")
        self.on = bool(fmt == "auditd" and not synthetic and self.host and self.sender.startswith("token:"))
        self.learning, self.exceptions, self.hits, self.seen = None, {}, {}, {}
        self.store, self.parents, self.vouchers, self._matchers = "", {}, {}, None

    def load(self):
        """Read the learning period and the active exceptions once."""
        if not self.on:
            return self
        conn, now = self.conn, now_iso()
        self.now = now
        for p in endpoints._periods(conn, CATEGORY):
            if fold(p["host"]) == fold(self.host) and p["started_at"] <= now < p["end"]:
                self.learning = p
        for row in conn.execute("SELECT * FROM process_exceptions WHERE revoked_at IS NULL AND disabled_at IS NULL"
                                " AND expires_at > ?", (now,)):
            if row["host"] is not None and (fold(row["host"]) != fold(self.host) or row["sender"] not in (None, self.sender)):
                continue
            conditions = json.loads(row["conditions"])
            key = (conditions["exe"], _command(conditions["args"]))
            # Only what was learned on one server may reach a command the table otherwise keeps.
            learned = row["origin"] == "learned" and row["host"] is not None
            self.exceptions.setdefault(key, []).append((row["id"], conditions, learned))
        self.store = conn.execute("PRAGMA database_list").fetchone()[2]
        return self

    def _fragment_of_dropped(self, event):
        key = event.get("dedup_key")
        if not key or event.get("syscall"):
            return False
        with _recent_lock:
            return (self.store, self.sender, key) in _recent

    def suppresses(self, event, parent=None):
        """Whether to drop this event, counting it for the exception when so."""
        if not self.on:
            return False
        if self._fragment_of_dropped(event):   # part of an execution already counted
            self.dropped_keys.add(event["dedup_key"])
            return True
        options = self.exceptions.get((event.get("exe"), event.get("cmdline")))
        if not options or not _is_execution(event) or fold(event.get("host")) != fold(self.host):
            return False
        f = facts(event)
        if f is None:
            return False
        f["parent"] = parent
        if never_reason(event, f):
            return False
        if recommendations.keep_reason(f["exe"], f["args"]):
            options = [o for o in options if o[2] and o[1].get("parent")]
        found = next((i for i, c, _ in options if all(f[k] == v for k, v in c.items())), None)
        if found is None:
            return False
        if self._matchers is None:
            self._matchers = _custom_matchers(self.conn)
        if _rule_matching(self._matchers, event):
            return False
        self.hits[found] = self.hits.get(found, 0) + 1
        self.suppressed += 1
        self.dropped_keys.add(event["dedup_key"])
        return True

    def observe(self, event, parent=None):
        """Count an execution towards the server's baseline while it is learning."""
        if not self.learning or not _is_execution(event) or fold(event.get("host")) != fold(self.host):
            return
        f = facts(event)
        if f is None:
            return
        f["parent"] = parent
        blocked = never_reason(event, f)
        key = _signature(self.sender, f, event.get("outcome"))
        item = self.seen.get(key)
        if item:
            item["count"] += 1
            item["first"], item["last"] = min(item["first"], event["ts"]), max(item["last"], event["ts"])
            item["blocked"] = _merge_blocked(item["blocked"], blocked)
            item["parent"] = parent or item["parent"]
            return
        self.seen[key] = {"facts": f, "count": 1, "first": event["ts"], "last": event["ts"], "parent": parent,
                          "outcome": event.get("outcome"), "blocked": blocked, "message": event.get("message")}

    def _parent(self, event):
        """The program that started this execution, when it is in the same batch. Also remembers this one.

        The two programs inside a health check count their parent only when that shell was itself one, so that
        the same command under a shell started some other way is stored whole.
        """
        if not _is_execution(event) or fold(event.get("host")) != fold(self.host):
            return None
        parent, checking = self.parents.get(event.get("ppid"), (None, False))
        if parent is None and _health_command(event):
            parent = self._vouched(event.get("ppid"))
        if _docker_exec(event):
            voucher = {"exe": event.get("exe"), "used": False}
            self.vouchers[event.get("pid")] = self.vouchers[event.get("ppid")] = voucher
        if event.get("pid") is not None and event.get("outcome") == "success":
            self.parents[event["pid"]] = (event.get("exe"), _health_shell(event, parent))
        # Only a shell is withheld: a web server that starts pg_isready must still be seen to.
        if parent in ("/usr/bin/dash", "/bin/dash") and not checking and _inner_step(event):
            return None
        return parent

    def _vouched(self, ppid):
        """runc, for a health check's shell whose parent the audit log never showed.

        Docker's `runc exec` usually ends before the shell starts, which leaves the shell to the containerd shim
        that ran runc. The shim started long ago and has no record. So a `runc exec` earlier in this upload with
        that parent stands for it, once.
        """
        voucher = self.vouchers.get(ppid)
        if ppid is None or voucher is None or voucher["used"]:
            return None
        voucher["used"] = True
        return voucher["exe"]

    def apply(self, events):
        """The events to store."""
        if not self.on:
            return events
        kept = []
        for event in events:
            # Before anything is dropped, so that a dropped execution is still known as a parent.
            parent = self._parent(event)
            if self.suppresses(event, parent):
                continue
            self.observe(event, parent)
            kept.append(event)
        return kept

    def save(self):
        """Write the batch's counters and patterns: one row per exception or pattern, none per event."""
        conn = self.conn
        for exception_id, n in self.hits.items():
            conn.execute(
                "INSERT INTO suppression_stats(exception_id, host, suppressed, first_matched, last_matched)"
                " VALUES (?,?,?,?,?) ON CONFLICT(exception_id, host) DO UPDATE SET"
                " suppressed = suppressed + excluded.suppressed, last_matched = excluded.last_matched",
                (exception_id, self.learning_host(), n, self.now, self.now))
        if not self.seen:
            return
        host = self.learning_host()
        room = PATTERN_LIMIT - conn.execute("SELECT COUNT(*) FROM process_patterns WHERE host = ? COLLATE NOCASE",
                                            (host,)).fetchone()[0]
        groups = process_groups.assign(conn, host, self.sender, self.learning["id"], [
            {**item, "exe": item["facts"]["exe"] or "", "args": item["facts"]["args"]} for item in self.seen.values()])
        variants = {}   # patterns each changing group already has
        for (key, item), group in zip(self.seen.items(), groups):
            f = item["facts"]
            group_id = group and group["id"]
            found = conn.execute("SELECT id, blocked FROM process_patterns WHERE host = ? COLLATE NOCASE AND signature = ?",
                                 (host, key)).fetchone()
            if found:
                conn.execute(
                    "UPDATE process_patterns SET count = count + ?, first_seen = MIN(first_seen, ?),"
                    " last_seen = MAX(last_seen, ?), learning_id = ?, blocked = ?, message = ?,"
                    " parent_exe = COALESCE(?, parent_exe), group_id = ? WHERE id = ?",
                    (item["count"], item["first"], item["last"], self.learning["id"],
                     _merge_blocked(found["blocked"], item["blocked"]),
                     item["message"], item["parent"], group_id, found["id"]))
                continue
            if group and group["variable"]:
                # Values that change every run would fill the table: the group keeps counting past the cap.
                if group_id not in variants:
                    variants[group_id] = conn.execute("SELECT COUNT(*) FROM process_patterns WHERE group_id = ?",
                                                      (group_id,)).fetchone()[0]
                if variants[group_id] >= process_groups.VARIANTS_PER_GROUP:
                    continue
                variants[group_id] += 1
            if room > 0:
                room -= 1
                conn.execute(
                    "INSERT INTO process_patterns(host, sender, learning_id, signature, exe, comm, args, uid, euid,"
                    " auid, cwd, subject, parent_exe, outcome, blocked, message, count, first_seen, last_seen,"
                    " group_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (host, self.sender, self.learning["id"], key, f["exe"] or "", f["comm"], json.dumps(f["args"]),
                     f["uid"], f["euid"], f["auid"], f["cwd"], f["subject"], item["parent"], item["outcome"],
                     item["blocked"], item["message"], item["count"], item["first"], item["last"], group_id))

    def learning_host(self):
        return self.learning["host"] if self.learning else self.host

    def committed(self):
        if not self.dropped_keys:
            return
        with _recent_lock:
            for key in self.dropped_keys:
                _recent[(self.store, self.sender, key)] = True
            while len(_recent) > DROPPED_KEYS:
                _recent.popitem(last=False)


# --- Reading ----------------------------------------------------------------------------------

def _interpreter(exe):
    name = posixpath.basename(exe or "").rstrip("0123456789.")
    return name in INTERPRETERS


def _concerns(row, matchers):
    out = []
    if _interpreter(row["exe"]):
        out.append("it runs other code, which the arguments may not show")
    rule = _rule_matching(matchers, {
        "event_type": "process_start", "message": row["message"], "host": row["host"], "outcome": row["outcome"],
        "severity": "info", "ts": row["last_seen"]})
    if rule:
        out.append(f"the detection rule \"{rule}\" matches it, so these events will still be stored")
    return out


def statistics(conn):
    """What suppression has saved, over every server."""
    totals = [dict(r) for r in conn.execute(
        "SELECT host, SUM(suppressed) AS suppressed, MIN(first_matched) AS first_matched,"
        " MAX(last_matched) AS last_matched FROM suppression_stats GROUP BY host COLLATE NOCASE ORDER BY 2 DESC")]
    active = conn.execute("SELECT COUNT(*) FROM process_exceptions WHERE revoked_at IS NULL AND disabled_at IS NULL"
                          " AND expires_at > ?", (now_iso(),)).fetchone()[0]
    return {"suppressed": sum(t["suppressed"] for t in totals), "active_exceptions": active, "servers": totals}


_ADVICE_ORDER = {"Candidate": 0, "Review": 1, "Keep": 2}


def detail(conn, host):
    """GET /api/endpoints/process?host=: the learning state, patterns, exceptions and what they saved.

    Without a host, the statistics alone.
    """
    if host is None:
        return {"statistics": statistics(conn)}
    host, now = endpoints._known_host(conn, host), now_iso()
    periods = [p for p in endpoints._periods(conn, CATEGORY) if fold(p["host"]) == fold(host)]
    period = periods[-1] if periods else None
    matchers = _custom_matchers(conn)
    judged = []
    for r in conn.execute("SELECT * FROM process_patterns WHERE host = ? COLLATE NOCASE", (host,)):
        item = dict(r)
        item["args"] = json.loads(item["args"])
        # Judged when read, so a changed table also applies to patterns learned before.
        item["recommendation"] = recommendations.recommend(item["exe"], item["args"], item["count"],
                                                           item["parent_exe"], item["blocked"])
        item["health"] = item["recommendation"]["health"]
        if item["recommendation"]["decision"] == "Keep":
            item["blocked"] = item["recommendation"]["reason"]
        judged.append(item)
    # What can be acted on comes first, so that a long list of kept commands never hides it.
    judged.sort(key=lambda i: (i["status"] != "pending", _ADVICE_ORDER[i["recommendation"]["decision"]],
                               -i["count"], i["id"]))
    advice = {name: 0 for name in _ADVICE_ORDER}
    for item in judged:
        advice[item["recommendation"]["decision"]] += 1
    patterns = judged[:SHOWN]
    for item in patterns:
        item["concerns"] = _concerns(item, matchers)
        item["interpreter"] = _interpreter(item["exe"])
        item["conditions"] = _conditions_of(item)
        del item["signature"], item["message"]
    counts = {"pending": 0, "approved": 0, "rejected": 0}
    counts.update((r[0], r[1]) for r in conn.execute(
        "SELECT status, COUNT(*) FROM process_patterns WHERE host = ? COLLATE NOCASE GROUP BY status", (host,)))
    exceptions = []
    for r in conn.execute(
            "SELECT x.*, COALESCE(SUM(s.suppressed), 0) AS suppressed, MIN(s.first_matched) AS first_matched,"
            " MAX(s.last_matched) AS last_matched FROM process_exceptions x"
            " LEFT JOIN suppression_stats s ON s.exception_id = x.id AND s.host = ? COLLATE NOCASE"
            " WHERE x.host = ? COLLATE NOCASE OR x.host IS NULL GROUP BY x.id ORDER BY x.id DESC LIMIT ?",
            (host, host, SHOWN)):
        item = dict(r)
        item["conditions"] = json.loads(item["conditions"])
        c = item["conditions"]
        kept = recommendations.keep_reason(c["exe"], c["args"])
        if kept and item["origin"] == "learned" and item["host"] is not None:
            step = health_checks.step(c["exe"], c["args"])
            if step and c.get("parent") in step[1]:
                kept = None
        item["state"] = ("removed" if item["revoked_at"] else "expired" if item["expires_at"] <= now
                         else "disabled" if item["disabled_at"] else "not applied" if kept else "active")
        exceptions.append(item)
    held = [dict(r) for r in conn.execute(
        "SELECT l.id, l.rule_id, r.name AS rule_name, l.severity, l.title, l.event_count, l.last_seen, l.status"
        " FROM learning_findings l LEFT JOIN rules r ON r.id = l.rule_id WHERE l.learning_id IN"
        " (SELECT id FROM endpoint_learning WHERE category = ? AND host = ? COLLATE NOCASE)"
        " AND l.status = 'pending' ORDER BY l.id DESC LIMIT 50", (CATEGORY, host))]
    return {"host": host, "stage": endpoints._stage(period, now), "learning": period, "patterns": patterns,
            "counts": counts, "advice": advice, "exceptions": exceptions, "held": held,
            "statistics": statistics(conn), "guide": recommendations.guide(),
            "groups": process_groups.listing(conn, host),
            "limits": {"learning_days": endpoints.MAX_LEARN_DAYS, "learning_default": endpoints.DEFAULT_LEARN_DAYS,
                       "exception_days": endpoints.MAX_EXCEPTION_DAYS}}


# --- Changing (admins) ------------------------------------------------------------------------

def _conditions_of(pattern):
    """What a learned exception compares: everything known about the execution except the context."""
    out = {"exe": pattern["exe"], "args": pattern["args"]}
    out.update({k: pattern[k] for k in ("uid", "euid", "auid", "cwd", "subject")})
    parent = _health_parent(pattern)
    if parent:
        out["parent"] = parent
    return out


def clean_conditions(conditions):
    if not isinstance(conditions, dict) or set(conditions) - set(FIELDS):
        raise EndpointError(f"conditions must be an object with any of {', '.join(FIELDS)}")
    exe, args = conditions.get("exe"), conditions.get("args")
    if not isinstance(exe, str) or not exe.startswith("/") or _writable(exe):
        raise EndpointError("exe must be the full path of a program outside user-writable folders")
    if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args) \
            or len(" ".join(args)) > ARGS_LIMIT:
        raise EndpointError("args must be the whole argument list, the program name first")
    out = {"exe": exe, "args": args}
    for field in FIELDS[2:]:
        if field not in conditions:
            continue
        value = conditions[field]
        if field in NUMBERS:
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= auditd.UNSET:
                raise EndpointError(f"{field} must be a user number")
        elif value is not None and (not isinstance(value, str) or len(value) > 1024):
            raise EndpointError(f"{field} must be text")
        out[field] = value
    return out


def _insert_exception(conn, host, sender, conditions, reason, origin, pattern_id, actor, now, expires):
    stored = json.dumps(conditions, sort_keys=True)
    if conn.execute("SELECT 1 FROM process_exceptions WHERE host IS ? AND sender IS ? AND conditions = ?"
                    " AND revoked_at IS NULL AND expires_at > ?", (host, sender, stored, now)).fetchone():
        raise EndpointError("this exception already exists", 409)
    new_id = conn.execute(
        "INSERT INTO process_exceptions(host, sender, conditions, reason, origin, pattern_id, created_at,"
        " created_by, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (host, sender, stored, reason, origin, pattern_id, now, actor, expires)).lastrowid
    audit(conn, actor, "process_exception_added", host or "all servers",
          {"id": new_id, "conditions": conditions, "origin": origin, "reason": reason, "expires_at": expires})
    return new_id


def _ids(value):
    if not isinstance(value, list) or not 0 < len(value) <= endpoints.MAX_EXCEPTIONS_PER_REQUEST \
            or any(isinstance(i, bool) or not isinstance(i, int) for i in value):
        raise EndpointError(f"pattern_ids must be a list of 1-{endpoints.MAX_EXCEPTIONS_PER_REQUEST} pattern ids")
    return sorted(set(value))


def _terms(reason, days):
    days = endpoints._days(days, endpoints.DEFAULT_EXCEPTION_DAYS, endpoints.MAX_EXCEPTION_DAYS, "expiry in days")
    return endpoints._reason(reason), days


def approve(conn, host, pattern_ids, reason, days, actor, acknowledge=False):
    """Turn reviewed patterns into active exceptions for this server, all or none."""
    pattern_ids, (reason, days) = _ids(pattern_ids), _terms(reason, days)
    with transaction(conn):
        host, now = endpoints._known_host(conn, host), now_iso()
        periods = [p for p in endpoints._periods(conn, CATEGORY) if fold(p["host"]) == fold(host)]
        if periods and endpoints._stage(periods[-1], now) == "learning":
            raise EndpointError("finish learning before approving what it found", 409)
        expires = iso(parse_iso(now) + timedelta(days=days))
        created = []
        for pattern_id in pattern_ids:
            row = conn.execute("SELECT * FROM process_patterns WHERE id = ? AND host = ? COLLATE NOCASE",
                               (pattern_id, host)).fetchone()
            if row is None or row["status"] == "approved":
                raise EndpointError("a chosen pattern is gone or already approved; reload the page", 409)
            args = json.loads(row["args"])
            kept = row["blocked"] or (None if _health_parent({**dict(row), "args": args})
                                      else recommendations.keep_reason(row["exe"], args))
            if kept:
                raise EndpointError(f"{row['exe']} cannot be suppressed: {kept}")
            if _interpreter(row["exe"]) and acknowledge is not True:
                raise EndpointError(f"{row['exe']} runs other code that its arguments may not show; confirm it "
                                    "to continue", 409)
            pattern = dict(row)
            pattern["args"] = json.loads(pattern["args"])
            exception_id = _insert_exception(conn, host, row["sender"], clean_conditions(_conditions_of(pattern)),
                                             reason, "learned", pattern_id, actor, now, expires)
            conn.execute("UPDATE process_patterns SET status = 'approved' WHERE id = ?", (pattern_id,))
            created.append(exception_id)
    return {"host": host, "created": created, "expires_at": expires}


def reject(conn, host, pattern_ids, actor):
    """Mark patterns as not to be suppressed."""
    pattern_ids = _ids(pattern_ids)
    with transaction(conn):
        host = endpoints._known_host(conn, host)
        n = sum(conn.execute("UPDATE process_patterns SET status = 'rejected' WHERE id = ? AND status = 'pending'"
                             " AND host = ? COLLATE NOCASE", (i, host)).rowcount for i in pattern_ids)
        if not n:
            raise EndpointError("these patterns are no longer waiting for a decision", 409)
        audit(conn, actor, "process_patterns_rejected", host, {"count": n, "ids": pattern_ids[:50]})
    return {"host": host, "rejected": n}


def _id_list(value, what):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > endpoints.MAX_REMOVED_PER_REQUEST \
            or any(isinstance(i, bool) or not isinstance(i, int) for i in value):
        raise EndpointError(f"{what} must be a list of at most {endpoints.MAX_REMOVED_PER_REQUEST} ids")
    return sorted(set(value))


def remove(conn, host, actor, pattern_ids=None, group_ids=None, everything=False):
    """Forget learned commands. Stored events and exceptions stay; a command seen while learning returns.

    An approved pattern is not removed: its exception would be left with nothing to show what it was learned from.
    """
    pattern_ids, group_ids = _id_list(pattern_ids, "pattern_ids"), _id_list(group_ids, "group_ids")
    if everything is not True and not pattern_ids and not group_ids:
        raise EndpointError("choose what to remove")
    with transaction(conn):
        host = endpoints._known_host(conn, host)
        mine = "host = ? COLLATE NOCASE"
        if everything is True:
            group_ids = [r[0] for r in conn.execute(f"SELECT id FROM process_groups WHERE {mine}", (host,))]
            pattern_ids = [r[0] for r in conn.execute(f"SELECT id FROM process_patterns WHERE {mine}", (host,))]
        chosen, groups = set(pattern_ids), set()
        for group_id in group_ids:
            if conn.execute(f"SELECT 1 FROM process_groups WHERE id = ? AND {mine}", (group_id, host)).fetchone():
                groups.add(group_id)
                chosen.update(r[0] for r in conn.execute("SELECT id FROM process_patterns WHERE group_id = ?",
                                                         (group_id,)))
        removed, runs = 0, {}
        for pattern_id in sorted(chosen):
            row = conn.execute(f"SELECT group_id, count, status FROM process_patterns WHERE id = ? AND {mine}",
                               (pattern_id, host)).fetchone()
            if row is None or row["status"] == "approved":
                continue
            conn.execute("DELETE FROM process_patterns WHERE id = ?", (pattern_id,))
            removed += 1
            if row["group_id"] is not None:
                runs[row["group_id"]] = runs.get(row["group_id"], 0) + row["count"]
        dropped = 0
        for group_id in groups | set(runs):
            if conn.execute("SELECT 1 FROM process_patterns WHERE group_id = ?", (group_id,)).fetchone():
                conn.execute("UPDATE process_groups SET count = MAX(count - ?, 0) WHERE id = ?",
                             (runs.get(group_id, 0), group_id))
            else:   # runs counted past the cap of a changing group go with it
                dropped += conn.execute("DELETE FROM process_groups WHERE id = ?", (group_id,)).rowcount
        if not removed and not dropped:
            raise EndpointError("nothing to remove: approved commands stay until their exception is removed", 409)
        audit(conn, actor, "process_learning_removed", host,
              {"patterns": removed, "groups": dropped, "everything": everything is True})
    return {"host": host, "removed": removed, "groups": dropped}


def add_exception(conn, host, conditions, reason, days, actor, acknowledge=False):
    """A manual exception. host None means every server, and must be asked for by name."""
    conditions, (reason, days) = clean_conditions(conditions), _terms(reason, days)
    kept = recommendations.keep_reason(conditions["exe"], conditions["args"])
    if kept:
        raise EndpointError(f"{conditions['exe']} cannot be suppressed: {kept}")
    if _interpreter(conditions["exe"]) and acknowledge is not True:
        raise EndpointError("this program runs other code that its arguments may not show; confirm it to continue", 409)
    with transaction(conn):
        host = None if host is None else endpoints._known_host(conn, host)
        now = now_iso()
        expires = iso(parse_iso(now) + timedelta(days=days))
        new_id = _insert_exception(conn, host, None, conditions, reason, "manual", None, actor, now, expires)
    return {"id": new_id, "host": host, "expires_at": expires}


def change_exception(conn, exception_id, action, actor):
    """disable, enable or revoke. The row and its counters stay as history."""
    with transaction(conn):
        row = conn.execute("SELECT * FROM process_exceptions WHERE id = ?", (exception_id,)).fetchone()
        if row is None:
            raise EndpointError("exception not found", 404)
        if row["revoked_at"]:
            raise EndpointError("the exception was already removed", 409)
        now = now_iso()
        if action == "revoke":
            conn.execute("UPDATE process_exceptions SET revoked_at = ?, revoked_by = ? WHERE id = ?",
                         (now, actor, exception_id))
            conn.execute("UPDATE process_patterns SET status = 'pending' WHERE id = ?", (row["pattern_id"],))
        else:
            conn.execute("UPDATE process_exceptions SET disabled_at = ?, disabled_by = ? WHERE id = ?",
                         (None, None, exception_id) if action == "enable" else (now, actor, exception_id))
        audit(conn, actor, f"process_exception_{action}d", row["host"] or "all servers", {"id": exception_id})
    return {"id": exception_id, "action": action}
