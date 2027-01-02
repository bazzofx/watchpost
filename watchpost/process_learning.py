"""Process behaviour learning, and the filter that drops approved process executions before they are stored.

Learning uses the endpoint learning periods (endpoints.py) with category `process`. While one runs, the process
executions a server sends are stored as usual and also counted as patterns. Learning never drops anything. After
it ends an admin approves or rejects patterns, and an approved one becomes a process exception.

`Screen` is the filter. engine.store_batch builds one for each batch: it reads the active exceptions once, so an
event costs a dictionary lookup and no query, and a change takes effect with the next batch.

A manual `any_args` exception names only the program (and optionally the user): every successful run of it is
dropped, whatever its arguments, folder or terminal. Watched audit keys, threat matches, incomplete events and
runs a Sigma rule or promoted search matches are still stored.

Keep, Review and Candidate are advice. An admin may exclude any command; one the advice is against needs a
confirmation, and its exception is marked `override`.

An event is dropped only when all of these hold. Anything unclear is stored.
- It is a native `auditd` upload made with an API token, from the source `<host>-audit`.
- The audit event is complete and is not on a threat list.
- An active exception matches the executable, every argument and the rest of its conditions. A `normalised`
  exception compares the command with its generated values replaced (process_groups.normalise).
- Without `override`: `never_reason` finds nothing against it, and for a command the table advises keeping it is a
  recognised health check (health_checks.py) under an exception learned on this server that names the same parent.
  With `override`: its outcome is the one that was learned.
- No enabled Sigma rule or promoted search matches it.

The Trained Telemetry Pool (trained_pool.py) is a second, shipped source of commands, off until an admin turns it
on. It is read after the exceptions, never overrides the advice, and also stores what an enabled runtime rule
matches. In shadow mode it only counts.
"""

import copy
import hashlib
import json
import posixpath
import re
import shlex
import threading
from collections import OrderedDict

from . import (auditd, endpoints, health_checks, process_groups, recommendations, runtime_rules, search_rules, sigma,
               trained_pool)
from .db import audit, now_iso, parse_iso, transaction
from .endpoints import EndpointError, fold

CATEGORY = "process"
# Exact values an exception compares. exe and args are always required.
FIELDS = ("exe", "args", "uid", "euid", "auid", "cwd", "subject", "comm", "parent")
UNSEEN_PARENT = "the parent program was not seen, so it cannot be recognised as a health check"
OTHER_PARENT = "it was also started by a parent that a health check does not have"
NUMBERS = ("uid", "euid", "auid")
# Conditions that say how to compare, not what to compare.
_META = ("override", "normalised", "outcome", "any_args")
# What two patterns must share for one normalised exception to cover both.
_SHARED = ("exe", "args", "uid", "euid", "auid", "cwd", "subject", "task_dir")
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
# Who started what in the latest uploads, per sender and server: a health check can be cut between two of them.
_carried = OrderedDict()
CARRY_SECONDS = 10         # by the events' own times; a process number is reused later
CARRY_KEYS = 2000          # process numbers remembered per sender and server
CARRY_SENDERS = 200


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


def _generic(f):
    """The execution with the values that change every run replaced."""
    n = process_groups.normalise(f["exe"], f["args"], f["cwd"])
    return {**f, "args": n["args"], "cwd": n["cwd"], "task_dir": n["task_dir"]}


def never_reason(event, f):
    """Why this execution is never suppressed, or None."""
    if event.get("outcome") != "success" or event.get("exit_code") != 0:
        return "it failed"
    if event.get("audit_key") != "wp_exec" or event.get("severity") != "info":
        return "it matched a watched audit key"
    if event.get("category") != "process":
        return "sudo and su are advised Keep"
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


def _any_args_covers(event, conditions):
    """Whether an `any_args` exception drops this run of its program. The arguments are not looked at."""
    return (not event.get("partial") and not event.get("threat") and event.get("outcome") == "success"
            and event.get("audit_key") == "wp_exec" and event.get("severity") == "info"
            and ("uid" not in conditions or event.get("uid") == conditions["uid"]))


def _merge_blocked(old, new):
    """Why a pattern is blocked after another sighting. Another parent is remembered; a missing one says nothing."""
    if OTHER_PARENT in (old, new):
        return OTHER_PARENT
    return old if new == UNSEEN_PARENT else new


def _health_command(event):
    return (event.get("cmdline") or "").startswith(("/bin/sh -c pg_isready", '/bin/sh -c "pg_isready'))


def _runc_exec(event):
    return event.get("exe") in ("/usr/sbin/runc", "/usr/bin/runc") and " exec " in f"{event.get('cmdline') or ''} "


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


def _recently(earlier, later):
    """Whether two event times are close enough for a process number to still mean the same process."""
    return (parse_iso(later) - parse_iso(earlier)).total_seconds() <= CARRY_SECONDS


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


def _runtime_matchers(conn):
    """[(rule name, event -> bool)] for the enabled runtime rules, which _custom_matchers does not hold."""
    out = []
    for row in conn.execute("SELECT id, name, params FROM rules WHERE enabled = 1"):
        if not runtime_rules.is_runtime(row["id"]):
            continue
        try:
            params = json.loads(row["params"])
            out.append((row["name"], lambda event, i=row["id"], p=params:
                        runtime_rules.explain(i, event, p)[1] is None))
        except Exception:
            out.append((row["name"], lambda event: True))   # a rule that cannot be read keeps everything
    return out


def _pool_rule(pool, settings, event, f, matchers):
    """The trained pool rule that may drop this run, or None. The same checks as an exception without override."""
    rule = pool.match(f["exe"], f["args"])
    if (rule is None or not trained_pool.enabled(rule, settings) or never_reason(event, f)
            or recommendations.keep_reason(f["exe"], f["args"])
            or _rule_matching(matchers, {**event, "parent_exe": f.get("parent")})):
        return None
    return rule


def trained_preview(conn, limit=200000):
    """What the enabled pool rules would drop among the newest stored executions, whatever the mode. Reads only."""
    pool, settings = trained_pool.load(), trained_pool.load_settings(conn)
    matchers = _custom_matchers(conn) + _runtime_matchers(conn)
    scanned, hosts, categories, rules = 0, {}, {}, {}
    for row in conn.execute("SELECT * FROM events WHERE syscall IN ('execve', 'execveat') ORDER BY id DESC LIMIT ?",
                            (limit,)):
        scanned += 1
        if not pool.wants(row["exe"]):
            continue
        event = dict(row)
        f = facts(event)
        rule = f and _pool_rule(pool, settings, event, f, matchers)
        if rule:
            for counter, key in ((hosts, event["host"]), (categories, rule["category"]), (rules, rule["id"])):
                counter[key] = counter.get(key, 0) + 1
    return {"scanned": scanned, "matched": sum(rules.values()), "hosts": hosts, "categories": categories,
            "rules": rules, "limit": limit}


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
        self.normalised = {}   # exe -> exceptions whose arguments change every run
        self.any_args = {}     # exe -> exceptions that cover every run of a program
        self.store, self.parents, self.vouchers, self._matchers = "", {}, {}, None
        self.earlier = ({}, {})   # parents and vouchers from the latest uploads
        self.pool, self.pool_settings, self.pool_hits, self._pool_matchers = None, None, {}, None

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
                                " AND (expires_at IS NULL OR expires_at > ?)", (now,)):
            if row["host"] is not None and (fold(row["host"]) != fold(self.host) or row["sender"] not in (None, self.sender)):
                continue
            conditions = json.loads(row["conditions"])
            # Without an override, only what was learned on one server reaches a command the table advises keeping.
            learned = row["origin"] == "learned" and row["host"] is not None
            option = (row["id"], conditions, learned)
            if conditions.get("any_args"):
                self.any_args.setdefault(conditions["exe"], []).append(option)
            elif conditions.get("normalised"):
                self.normalised.setdefault(conditions["exe"], []).append(option)
            else:
                self.exceptions.setdefault((conditions["exe"], _command(conditions["args"])), []).append(option)
        settings = trained_pool.load_settings(conn)
        if settings["mode"] != "off":
            self.pool, self.pool_settings = trained_pool.load(), settings
        self.store = conn.execute("PRAGMA database_list").fetchone()[2]
        with _recent_lock:
            # Copied, so that an upload that is rolled back uses up no voucher.
            self.earlier = copy.deepcopy(_carried.get((self.store, self.sender, fold(self.host)), ({}, {})))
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
        options = (self.exceptions.get((event.get("exe"), event.get("cmdline")), [])
                   + self.normalised.get(event.get("exe"), []))
        wild = self.any_args.get(event.get("exe"), [])
        pooled = self.pool is not None and self.pool.wants(event.get("exe"))
        if not (options or wild or pooled) or not _is_execution(event) or fold(event.get("host")) != fold(self.host):
            return False
        f = None
        found = next((i for i, c, _ in wild if _any_args_covers(event, c)), None)
        if found is None and options:
            f = facts(event)
            if f is not None:
                f["parent"] = parent
                found = self._match(event, f, options)
        if found is None:
            return pooled and self._pooled(event, parent, f)
        if self._matchers is None:
            self._matchers = _custom_matchers(self.conn)
        if _rule_matching(self._matchers, event):
            return False
        self.hits[found] = self.hits.get(found, 0) + 1
        self.suppressed += 1
        self.dropped_keys.add(event["dedup_key"])
        return True

    def _pooled(self, event, parent, f):
        """Whether the trained pool drops this event. Shadow mode counts the match and keeps it."""
        f = f or facts(event)
        if f is None:
            return False
        f["parent"] = parent
        if self._pool_matchers is None:
            self._pool_matchers = _custom_matchers(self.conn) + _runtime_matchers(self.conn)
        rule = _pool_rule(self.pool, self.pool_settings, event, f, self._pool_matchers)
        if rule is None:
            return False
        key = (rule["id"], self.pool_settings["mode"])
        self.pool_hits[key] = self.pool_hits.get(key, 0) + 1
        if self.pool_settings["mode"] != "on":
            return False
        self.suppressed += 1
        self.dropped_keys.add(event["dedup_key"])
        return True

    def _match(self, event, f, options):
        """The id of the first exception that covers this execution, or None."""
        if event.get("threat"):
            return None
        refused = never_reason(event, f)
        kept = recommendations.keep_reason(f["exe"], f["args"])
        generic = None
        for exception_id, c, learned in options:
            if c.get("override"):
                if event.get("outcome") != c.get("outcome"):
                    continue
            elif refused or (kept and not (learned and c.get("parent"))):
                continue
            seen = f
            if c.get("normalised"):
                generic = seen = generic or _generic(f)
            if all(seen.get(k) == v for k, v in c.items() if k not in _META):
                return exception_id
        return None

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
        known = self.parents.get(event.get("ppid"))
        if known is None:
            known = self.earlier[0].get(event.get("ppid"))
            known = known if known and _recently(known[2], event["ts"]) else None
        parent, checking = known[:2] if known else (None, False)
        if parent is None and _health_command(event):
            parent = self._vouched(event.get("ppid"), event["ts"])
        if _runc_exec(event):
            # One that is not Docker's vouches for nothing, and cancels what an earlier one left unused.
            voucher = {"exe": event.get("exe"), "used": not _docker_exec(event), "ts": event["ts"]}
            self.vouchers[event.get("pid")] = self.vouchers[event.get("ppid")] = voucher
        if event.get("pid") is not None and event.get("outcome") == "success":
            self.parents[event["pid"]] = (event.get("exe"), _health_shell(event, parent), event["ts"])
        # Only a shell is withheld: a web server that starts pg_isready must still be seen to.
        if parent in ("/usr/bin/dash", "/bin/dash") and not checking and _inner_step(event):
            return None
        return parent

    def _vouched(self, ppid, ts):
        """runc, for a health check's shell whose parent the audit log never showed.

        Docker's `runc exec` usually ends before the shell starts, which leaves the shell to the containerd shim
        that ran runc. The shim started long ago and has no record. So a `runc exec` earlier in this upload with
        that parent stands for it, once. It may also be from just before this upload.
        """
        voucher = self.vouchers.get(ppid)
        if voucher is None:
            voucher = self.earlier[1].get(ppid)
            voucher = voucher if voucher and _recently(voucher["ts"], ts) else None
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
        for (rule_id, mode), n in self.pool_hits.items():
            conn.execute(
                "INSERT INTO trained_pool_stats(rule_id, host, mode, matched, first_matched, last_matched)"
                " VALUES (?,?,?,?,?,?) ON CONFLICT(rule_id, host, mode) DO UPDATE SET"
                " matched = matched + excluded.matched, last_matched = excluded.last_matched",
                (rule_id, self.learning_host(), mode, n, self.now, self.now))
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

    def _carry(self):
        """Keep this upload's parents and vouchers for the next one. Call with the lock held."""
        parents = {**self.earlier[0], **self.parents}
        if not parents:
            return
        vouchers = {**self.earlier[1], **self.vouchers}
        newest = max(entry[2] for entry in parents.values())
        fresh = [(pid, entry) for pid, entry in parents.items() if _recently(entry[2], newest)]
        key = (self.store, self.sender, fold(self.host))
        _carried[key] = (dict(fresh[-CARRY_KEYS:]),
                         {pid: v for pid, v in vouchers.items() if _recently(v["ts"], newest)})
        _carried.move_to_end(key)
        while len(_carried) > CARRY_SENDERS:
            _carried.popitem(last=False)

    def committed(self):
        with _recent_lock:
            if self.on:
                self._carry()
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
    if row.get("varies"):
        out.append("values that change every run are ignored, so excluding it excludes every run of this command")
    if row["blocked"] == "it is on a threat list":
        out.append("events on a threat list will still be stored")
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
                          " AND (expires_at IS NULL OR expires_at > ?)", (now_iso(),)).fetchone()[0]
    return {"suppressed": sum(t["suppressed"] for t in totals), "active_exceptions": active, "servers": totals}


_ADVICE_ORDER = {"Candidate": 0, "Review": 1, "Keep": 2}


def decision_of(item):
    return item["recommendation"]["decision"]


def _rows(conn, host):
    """The server's patterns. Those that differ only in values made fresh each run are one row."""
    rows, merged = [], {}
    for r in conn.execute("SELECT * FROM process_patterns WHERE host = ? COLLATE NOCASE ORDER BY id", (host,)):
        item = dict(r)
        item["args"] = json.loads(item["args"])
        item["ids"] = [item["id"]]
        conditions = _conditions_of(item)
        if not conditions.get("normalised"):
            rows.append(item)
            continue
        key = json.dumps([item["sender"], item["status"], item["outcome"], *[conditions.get(k) for k in _SHARED]])
        first = merged.get(key)
        if first is None:
            merged[key] = item
            rows.append(item)
            continue
        first["ids"].append(item["id"])
        first["count"] += item["count"]
        first["first_seen"] = min(first["first_seen"], item["first_seen"])
        first["last_seen"] = max(first["last_seen"], item["last_seen"])
        first["blocked"] = first["blocked"] or item["blocked"]
    return rows


def _drop_counters(conn, host):
    """What each exception that has dropped something here dropped, removed exceptions included."""
    return [{**dict(r), "conditions": json.loads(r["conditions"])} for r in conn.execute(
        "SELECT x.pattern_id, x.sender, x.conditions, s.suppressed, s.last_matched FROM process_exceptions x"
        " JOIN suppression_stats s ON s.exception_id = x.id WHERE s.host = ? COLLATE NOCASE", (host,))]


def _dropped(item, counters):
    """(logs dropped, when the last one was) for a learned command.

    Counted per exception, so one written by hand that covers several commands shows its total on each.
    """
    exact = {**item, "parent": item["parent_exe"]}
    total, last = 0, None
    for counter in counters:
        c = counter["conditions"]
        if counter["pattern_id"] not in item["ids"]:
            if counter["sender"] not in (None, item["sender"]) or c.get("outcome", "success") != item["outcome"] \
                    or (not (c.get("override") or c.get("any_args")) and _flag(item)):
                continue
            seen = _generic(exact) if c.get("normalised") else exact
            skip = _META + ("args",) if c.get("any_args") else _META
            if not all(seen.get(k) == v for k, v in c.items() if k not in skip):
                continue
        total += counter["suppressed"]
        last = max(last or "", counter["last_matched"])
    return total, last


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
    judged = _rows(conn, host)
    for item in judged:
        # Judged when read, so a changed table also applies to patterns learned before.
        item["recommendation"] = recommendations.recommend(item["exe"], item["args"], item["count"],
                                                           item["parent_exe"], item["blocked"])
        item["health"] = item["recommendation"]["health"]
    judged.sort(key=lambda i: (i["status"] != "pending", _ADVICE_ORDER[i["recommendation"]["decision"]],
                               -i["count"], i["id"]))
    advice = {name: 0 for name in _ADVICE_ORDER}
    patterns = []
    for item in judged:
        decision = item["recommendation"]["decision"]
        advice[decision] += 1
        # The page has a list per decision, so a long list of one never hides another.
        if advice[decision] <= SHOWN:
            patterns.append(item)
    counters = _drop_counters(conn, host)
    for item in patterns:
        # Kept apart from count and last_seen, which are only what was stored.
        item["dropped"], item["last_dropped"] = _dropped(item, counters)
        item["conditions"] = _conditions_of(item)
        item["override"] = bool(item["conditions"].get("override"))
        item["varies"] = bool(item["conditions"].get("normalised"))
        item["interpreter"] = _interpreter(item["exe"])
        item["confirm"] = item["override"] or item["varies"] or item["interpreter"]
        item["concerns"] = _concerns(item, matchers)
        if item["varies"]:
            item["args"] = item["conditions"]["args"]
        if decision_of(item) == "Keep":
            item["blocked"] = item["recommendation"]["reason"]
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
        kept = (None if c.get("override") or c.get("any_args")
                else recommendations.keep_reason(c["exe"], c["args"]))
        if kept and item["origin"] == "learned" and item["host"] is not None:
            step = health_checks.step(c["exe"], c["args"])
            if step and c.get("parent") in step[1]:
                kept = None
        item["state"] = ("removed" if item["revoked_at"] else "expired" if item["expires_at"] and item["expires_at"] <= now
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


# --- Finding one command ----------------------------------------------------------------------

SEARCH_SHOWN = 10
_PASTED_EXE = re.compile(r"\bexe=(\S+)")
_PASTED_COMMAND = re.compile(r"\bcmd=(.*?)(?:\s+key=\S+)?\s*$", re.S)


def _words(command):
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def _finder(query):
    """(exe, command, matches(exe, args)) for a pasted log line, or for any part of a command or program path."""
    exe, command = _PASTED_EXE.search(query), _PASTED_COMMAND.search(query)
    exe, command = exe and exe.group(1), command and command.group(1)
    if not command:
        needle = query.casefold()
        return exe, None, lambda e, args: needle in f"{e} {_command(args)} {' '.join(args)}".casefold()
    words = _words(command)

    def matches(e, args):
        if exe and e != exe:
            return False
        # A normalised exception holds placeholders where the pasted line holds this run's own values.
        return _command(args) == command or process_groups.normalise(e, args)["args"] \
            == process_groups.normalise(e, words)["args"]
    return exe, command, matches


def _differences(event, f, conditions):
    """The names of the conditions this stored run does not meet."""
    if conditions.get("normalised"):
        f = _generic(f)
    out = [k for k, v in conditions.items() if k not in _META and k != "parent" and f.get(k) != v]
    if conditions.get("override") and event.get("outcome") != conditions.get("outcome"):
        out.append("outcome")
    return out


def search(conn, host, query):
    """GET /api/endpoints/process/search: where one command is, and whether it is excluded. Reads only."""
    if not isinstance(query, str) or not 2 <= len(query.strip()) <= ARGS_LIMIT:
        raise EndpointError(f"search for 2-{ARGS_LIMIT} characters of a command, a program path or a log line")
    host, now = endpoints._known_host(conn, host), now_iso()
    exe, command, matches = _finder(query.strip())

    sql = "SELECT * FROM events WHERE host = ? COLLATE NOCASE AND syscall IN ('execve', 'execveat')"
    args = [host]
    if command:
        sql += " AND cmdline = ?" + (" AND exe = ?" if exe else "")
        args += [command, exe] if exe else [command]
    else:
        like = "%" + query.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql += " AND (cmdline LIKE ? ESCAPE '\\' OR exe LIKE ? ESCAPE '\\')"
        args += [like, like]
    total, last = conn.execute(sql.replace("SELECT *", "SELECT COUNT(*), MAX(ts)", 1), args).fetchone()
    newest = conn.execute(sql + " ORDER BY ts DESC, id DESC LIMIT 1", args).fetchone()
    newest = dict(newest) if newest else None
    shown = facts(newest) if newest else None
    by = newest and conn.execute("SELECT submitted_by FROM ingest_batches WHERE id = ?",
                                 (newest["batch_id"],)).fetchone()

    exceptions = []
    for r in conn.execute("SELECT * FROM process_exceptions WHERE (host = ? COLLATE NOCASE OR host IS NULL)"
                          " AND revoked_at IS NULL ORDER BY id DESC", (host,)):
        c = json.loads(r["conditions"])
        if c.get("any_args"):
            # It holds no arguments to compare, so a pasted line is matched on the program alone.
            named = (c["exe"] == exe if exe else posixpath.basename(c["exe"]) == posixpath.basename(_words(command)[0])
                     if command else query.strip().casefold() in f"{c['exe']} {_command(c['args'])}".casefold())
            if not named:
                continue
        elif not matches(c["exe"], c["args"]):
            continue
        state = ("expired" if r["expires_at"] and r["expires_at"] <= now else "disabled" if r["disabled_at"] else "active")
        differs = _differences(newest, shown, c) if shown and command else []
        if c.get("any_args") and newest and command:
            differs = [] if _any_args_covers(newest, c) else ["outcome, audit key or user"]
        if by and command and r["sender"] not in (None, by[0]):
            differs.append("sender")
        exceptions.append({"id": r["id"], "exe": c["exe"], "args": c["args"], "state": state, "differs": differs,
                           "scope": "host" if r["host"] else "global", "reason": r["reason"]})

    patterns = []
    for item in _rows(conn, host):
        if not matches(item["exe"], item["args"]):
            continue
        advice = recommendations.recommend(item["exe"], item["args"], item["count"], item["parent_exe"],
                                           item["blocked"])
        patterns.append({"id": item["id"], "exe": item["exe"], "args": item["args"], "status": item["status"],
                         "decision": advice["decision"], "count": item["count"], "last_seen": item["last_seen"],
                         "cwd": item["cwd"]})
    patterns.sort(key=lambda p: p["last_seen"], reverse=True)
    excluded = any(x["state"] == "active" and not x["differs"] for x in exceptions)
    return {"host": host, "excluded": excluded, "exceptions": exceptions[:SEARCH_SHOWN],
            "patterns": patterns[:SEARCH_SHOWN], "found": {"exceptions": len(exceptions), "patterns": len(patterns)},
            "stored": {"events": total, "last": last}}


# --- Changing (admins) ------------------------------------------------------------------------

def _flag(pattern):
    """Why the advice is against excluding this pattern, or None. It does not stop an admin."""
    return pattern["blocked"] or (None if _health_parent(pattern)
                                  else recommendations.keep_reason(pattern["exe"], pattern["args"]))


def _conditions_of(pattern):
    """What a learned exception compares: everything known about the execution except the context."""
    out = {"exe": pattern["exe"], "args": pattern["args"]}
    out.update({k: pattern[k] for k in ("uid", "euid", "auid", "cwd", "subject")})
    n = process_groups.normalise(pattern["exe"], pattern["args"], pattern["cwd"])
    if n["variables"]:   # exact arguments would never match a second time
        out.update(args=n["args"], cwd=n["cwd"], task_dir=n["task_dir"], normalised=True)
    if _flag(pattern):
        out.update(override=True, outcome=pattern["outcome"])
    else:
        parent = _health_parent(pattern)
        if parent:
            out["parent"] = parent
    return out


def _covered(conn, host, sender, conditions):
    """The patterns a normalised exception covers."""
    found = []
    for r in conn.execute("SELECT * FROM process_patterns WHERE host = ? COLLATE NOCASE AND sender = ? AND exe = ?",
                          (host, sender, conditions["exe"])):
        pattern = dict(r)
        pattern["args"] = json.loads(pattern["args"])
        theirs = _conditions_of(pattern)
        if theirs.get("normalised") and all(theirs.get(k) == conditions.get(k) for k in _SHARED) \
                and conditions.get("outcome", pattern["outcome"]) == pattern["outcome"]:
            found.append(pattern)
    return found


def clean_conditions(conditions, anywhere=False):
    if not isinstance(conditions, dict) or set(conditions) - set(FIELDS):
        raise EndpointError(f"conditions must be an object with any of {', '.join(FIELDS)}")
    exe, args = conditions.get("exe"), conditions.get("args")
    if not isinstance(exe, str) or not exe.startswith("/") or (_writable(exe) and not anywhere):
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
                    " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
                    (host, sender, stored, now)).fetchone():
        raise EndpointError("this exception already exists", 409)
    new_id = conn.execute(
        "INSERT INTO process_exceptions(host, sender, conditions, reason, origin, pattern_id, created_at,"
        " created_by, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (host, sender, stored, reason, origin, pattern_id, now, actor, expires)).lastrowid
    audit(conn, actor, "process_exception_added", host or "all servers",
          {"id": new_id, "conditions": conditions, "origin": origin, "reason": reason, "expires_at": expires})
    return new_id


def _ids(value):
    if not isinstance(value, list) or not 0 < len(value) <= endpoints.MAX_REMOVED_PER_REQUEST \
            or any(isinstance(i, bool) or not isinstance(i, int) for i in value):
        raise EndpointError(f"pattern_ids must be a list of 1-{endpoints.MAX_REMOVED_PER_REQUEST} pattern ids")
    return sorted(set(value))


def approve(conn, host, pattern_ids, reason, days, actor, acknowledge=False):
    """Turn reviewed patterns into active exceptions for this server, all or none."""
    pattern_ids, (reason, days) = _ids(pattern_ids), endpoints._terms(reason, days)
    with transaction(conn):
        host, now = endpoints._known_host(conn, host), now_iso()
        expires = endpoints._expiry(now, days)
        created, covered = [], set()
        for pattern_id in pattern_ids:
            if pattern_id in covered:   # the same command as one already chosen
                continue
            row = conn.execute("SELECT * FROM process_patterns WHERE id = ? AND host = ? COLLATE NOCASE",
                               (pattern_id, host)).fetchone()
            if row is None or row["status"] == "approved":
                raise EndpointError("a chosen pattern is gone or already approved; reload the page", 409)
            pattern = dict(row)
            pattern["args"] = json.loads(pattern["args"])
            conditions, same = _conditions_of(pattern), [pattern]
            if conditions.get("normalised"):
                same = _covered(conn, host, row["sender"], conditions)
                # The advice against any one of them is advice against the exception that covers them all.
                flagged = next((p for p in same if _flag(p)), None)
                if flagged:
                    conditions = _conditions_of(flagged)
            if acknowledge is not True:
                if conditions.get("override"):
                    why = f"the advice is to keep {row['exe']}: {_flag(pattern) or 'other runs of it are advised against'}"
                elif conditions.get("normalised"):
                    why = f"values that change every run of {row['exe']} are ignored, so every run is excluded"
                elif _interpreter(row["exe"]):
                    why = f"{row['exe']} runs other code that its arguments may not show"
                else:
                    why = None
                if why:
                    raise EndpointError(f"{why}; confirm it to continue", 409)
            if not (conditions.get("override") or conditions.get("normalised")):
                conditions = clean_conditions(conditions)
            exception_id = _insert_exception(conn, host, row["sender"], conditions, reason, "learned", pattern_id,
                                             actor, now, expires)
            for p in same:
                conn.execute("UPDATE process_patterns SET status = 'approved' WHERE id = ?", (p["id"],))
                covered.add(p["id"])
            created.append(exception_id)
    return {"host": host, "created": created, "expires_at": expires}


def reject(conn, host, pattern_ids, actor):
    """Turn patterns down: they are deleted from what was learned, and their executions stay stored.

    An approved one is left alone. A rejected command is learned again if it runs while learning is on.
    """
    pattern_ids = _ids(pattern_ids)
    with transaction(conn):
        host = endpoints._known_host(conn, host)
        n, _ = _forget(conn, host, pattern_ids)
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


def _forget(conn, host, pattern_ids, groups=()):
    """Delete the server's unapproved patterns among these, and any group left empty. Returns both counts."""
    removed, runs = 0, {}
    for pattern_id in sorted(pattern_ids):
        row = conn.execute("SELECT group_id, count, status FROM process_patterns WHERE id = ?"
                           " AND host = ? COLLATE NOCASE", (pattern_id, host)).fetchone()
        if row is None or row["status"] == "approved":
            continue
        conn.execute("DELETE FROM process_patterns WHERE id = ?", (pattern_id,))
        removed += 1
        if row["group_id"] is not None:
            runs[row["group_id"]] = runs.get(row["group_id"], 0) + row["count"]
    dropped = 0
    for group_id in set(groups) | set(runs):
        if conn.execute("SELECT 1 FROM process_patterns WHERE group_id = ?", (group_id,)).fetchone():
            conn.execute("UPDATE process_groups SET count = MAX(count - ?, 0) WHERE id = ?",
                         (runs.get(group_id, 0), group_id))
        else:   # runs counted past the cap of a changing group go with it
            dropped += conn.execute("DELETE FROM process_groups WHERE id = ?", (group_id,)).rowcount
    return removed, dropped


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
        removed, dropped = _forget(conn, host, chosen, groups)
        if not removed and not dropped:
            raise EndpointError("nothing to remove: approved commands stay until their exception is removed", 409)
        audit(conn, actor, "process_learning_removed", host,
              {"patterns": removed, "groups": dropped, "everything": everything is True})
    return {"host": host, "removed": removed, "groups": dropped}


def add_exception(conn, host, conditions, reason, days, actor, acknowledge=False):
    """A manual exception. host None means every server, and must be asked for by name."""
    if isinstance(conditions, dict) and conditions.get("any_args") is True:
        return _add_any_args(conn, host, conditions, reason, days, actor, acknowledge)
    conditions, (reason, days) = clean_conditions(conditions, anywhere=True), endpoints._terms(reason, days)
    kept = recommendations.keep_reason(conditions["exe"], conditions["args"])
    if not kept and (_writable(conditions["exe"])
                     or any(a.startswith("/") and _writable(a) for a in conditions["args"])):
        kept = "it uses a place that users can write to"
    if kept:
        if acknowledge is not True:
            raise EndpointError(f"the advice is to keep {conditions['exe']}: {kept}; confirm it to continue", 409)
        conditions.update(override=True, outcome="success")
    elif _interpreter(conditions["exe"]) and acknowledge is not True:
        raise EndpointError("this program runs other code that its arguments may not show; confirm it to continue", 409)
    with transaction(conn):
        host = None if host is None else endpoints._known_host(conn, host)
        now = now_iso()
        expires = endpoints._expiry(now, days)
        new_id = _insert_exception(conn, host, None, conditions, reason, "manual", None, actor, now, expires)
    return {"id": new_id, "host": host, "expires_at": expires}


def _add_any_args(conn, host, conditions, reason, days, actor, acknowledge):
    """Every run of one program. Always confirmed; never for a program in a place that users can write to."""
    exe = conditions.get("exe")
    if set(conditions) - {"exe", "uid", "any_args"}:
        raise EndpointError("an any-arguments exception names a program and optionally a user number")
    named = clean_conditions({"exe": exe, "args": ["*"], **({"uid": conditions["uid"]} if "uid" in conditions else {})})
    if posixpath.normpath(exe) != exe or exe.endswith("/"):
        raise EndpointError("exe must be the full path of a program")
    reason, days = endpoints._terms(reason, days)
    if acknowledge is not True:
        raise EndpointError(f"every successful run of {exe} would be dropped, whatever it does; confirm it to continue", 409)
    # `args` is only what the page shows: it is never compared.
    named.update(args=[posixpath.basename(exe), "*"], any_args=True)
    with transaction(conn):
        host = None if host is None else endpoints._known_host(conn, host)
        now = now_iso()
        expires = endpoints._expiry(now, days)
        new_id = _insert_exception(conn, host, None, named, reason, "manual", None, actor, now, expires)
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
            conditions = json.loads(row["conditions"])
            ids = [row["pattern_id"]]
            if conditions.get("normalised"):
                ids = [p["id"] for p in _covered(conn, row["host"], row["sender"], conditions)]
            conn.executemany("UPDATE process_patterns SET status = 'pending' WHERE id = ?", [(i,) for i in ids])
        else:
            conn.execute("UPDATE process_exceptions SET disabled_at = ?, disabled_by = ? WHERE id = ?",
                         (None, None, exception_id) if action == "enable" else (now, actor, exception_id))
        audit(conn, actor, f"process_exception_{action}d", row["host"] or "all servers", {"id": exception_id})
    return {"id": exception_id, "action": action}
