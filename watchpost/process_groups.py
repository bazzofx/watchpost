"""Behaviour groups: learned executions that differ only in generated values, counted as one.

`runc exec` gets a new temporary file name every time, so each run is a new pattern (process_learning.py). A group
collects them. Normalising is per program and per position: only the values named below are replaced, and only for
a program installed in a system folder. Anything else is compared as written.

A group is for reading and classifying. It never drops an event and never approves anything: exceptions still
match exact arguments. The original arguments stay on the patterns and the events.

Joining: an execution joins a group when its signature (normalised command and context) is equal and the parent
programs do not contradict each other. The similarity score says how sure that is (100, or 95 when only one side
knows the parent) and ranks the nearest other group of the same program for review. A score never merges two
different signatures.
"""

import hashlib
import json
import posixpath
import re

from . import config, health_checks, recommendations

WEIGHTS = {"executable": 25, "operation": 20, "runtime": 15, "flags": 10, "user": 10, "arguments": 10,
           "parent": 5, "security": 5}
# Read at start. A strong score is needed to join; a possible one is shown as a near miss.
STRONG = config._coerce_int("SIEM_GROUP_STRONG", config.os.environ.get("SIEM_GROUP_STRONG"), 1, 100, 90)
POSSIBLE = config._coerce_int("SIEM_GROUP_POSSIBLE", config.os.environ.get("SIEM_GROUP_POSSIBLE"), 1, 100, 75)

GROUP_LIMIT = 2000        # groups per server
VARIANTS_PER_GROUP = 20   # patterns kept for one group whose values change every run; the rest are only counted
VALUES_KEPT = 20          # examples kept of each changing value
SHOWN = 100
OBSERVATIONS_SHOWN = 20
COMPARED = 200            # groups of one program compared when the list is read

_HEX = r"[0-9a-f]{32,64}"
_CONTAINER = re.compile(_HEX)
# containerd's folder for one running container: <root>/<namespace>/<container id>[/file]
_TASK = re.compile(rf"(/run/containerd/io\.containerd\.runtime\.v2\.task/[A-Za-z0-9._-]+)/({_HEX})(?:/([^/]+))?")
_TEMP_PROCESS = re.compile(r"/tmp/runc-process\d+")

# Per program: options that are followed by a value (to find the operation), and which values are generated.
PROGRAMS = {
    "runc": {"takes_value": ("--root", "--log", "--log-format", "--criu", "--rootless"),
             "temporary": {"--process": (_TEMP_PROCESS, "/tmp/runc-process*", "Temporary process file")},
             "container_options": ()},
    "containerd-shim-runc-v2": {"takes_value": ("-namespace", "-address", "-publish-binary", "-id", "-bundle"),
                                "temporary": {}, "container_options": ("-id",)},
}


def _program(exe):
    """The rules for this program, only when it is installed where the name can be trusted."""
    if not (exe or "").startswith(recommendations.SYSTEM_DIRS) or posixpath.normpath(exe) != exe:
        return None
    return PROGRAMS.get(posixpath.basename(exe))


def _task_path(value):
    """(task folder, container id, placeholder, what it is) for a path inside a container's folder, or None."""
    found = _TASK.fullmatch(value or "")
    if not found:
        return None
    folder, container, name = found.groups()
    if name is None:
        return folder, container, "<containerd-task-dir>", "Container folder"
    if name == "log.json":
        return folder, container, "<containerd-log-path>", "Container log"
    if re.fullmatch(rf"{_HEX}\.pid", name):
        return folder, container, "<containerd-pid-file>", "PID file"
    return folder, container, f"<containerd-task-dir>/{name}", "Container file"


def normalise(exe, args, cwd=None):
    """{args, cwd, task_dir, variables, positions}: the command with generated values replaced.

    variables maps a name to this execution's value; positions are the argument numbers that were replaced.
    """
    args = list(args or [])
    out = {"args": list(args), "cwd": cwd, "task_dir": None, "variables": {}, "positions": []}
    program = _program(exe)
    if program is None:
        return out
    # "--root=/x" is one argument holding both; split so that the two spellings compare alike.
    split = [(i, None, a) for i, a in enumerate(args)]
    for n, (i, _, value) in enumerate(split):
        name, equals, rest = value.partition("=")
        if equals and name.startswith("--"):
            split[n] = (i, name + "=", rest)
    paths = [_task_path(value) for _, _, value in split] + [_task_path(cwd)]
    containers = {p[1] for p in paths if p}
    folders = {p[0] for p in paths if p}
    # Two containers or two namespaces in one command is not the usual form: leave all of it as written.
    one = len(containers) == 1 and len(folders) == 1
    container = next(iter(containers)) if one else None

    def replace(position, prefix, placeholder, what, value):
        out["args"][position] = (prefix or "") + placeholder
        out["variables"][what] = value
        out["positions"].append(position)

    for n, (position, prefix, value) in enumerate(split):
        if position == 0:
            continue
        option = prefix[:-1] if prefix else split[n - 1][2]
        temporary = program["temporary"].get(option)
        path = _task_path(value)
        if temporary and temporary[0].fullmatch(value):
            replace(position, prefix, temporary[1], temporary[2], value)
        elif path and one:
            replace(position, prefix, path[2], path[3], value)
        elif _CONTAINER.fullmatch(value) and (value == container or (not containers
                                                                     and option in program["container_options"])):
            replace(position, prefix, "<container-id>", "Container ID", value)
    if one:
        out["task_dir"] = next(iter(folders))
        out["variables"]["Container ID"] = container
        if _task_path(cwd):
            out["cwd"] = _task_path(cwd)[2]
    return out


def _operation(exe, args):
    """The subcommand: the first argument that is neither an option nor the value of one."""
    takes_value = (_program(exe) or {}).get("takes_value", ())
    skip = False
    for arg in args[1:]:
        if skip:
            skip = False
        elif arg.startswith("-"):
            skip = arg in takes_value
        else:
            return arg
    return None


def describe(exe, args, facts, outcome, parent):
    """Everything a group compares, from one execution. `facts` holds uid, euid, auid, cwd, subject, tty."""
    n = normalise(exe, args, facts.get("cwd"))
    return {"exe": exe or "", "args": n["args"], "cwd": n["cwd"], "task_dir": n["task_dir"],
            "operation": _operation(exe, n["args"]), "uid": facts.get("uid"), "euid": facts.get("euid"),
            "auid": facts.get("auid"), "subject": facts.get("subject"), "outcome": outcome,
            "terminal": int(bool(facts.get("tty"))), "parent_exe": parent,
            "variables": n["variables"], "positions": n["positions"]}


def signature(item):
    values = [item[k] for k in ("exe", "args", "cwd", "task_dir", "uid", "euid", "auid", "subject", "outcome",
                                "terminal")]
    return hashlib.sha256(json.dumps(values).encode("utf-8", "surrogatepass")).hexdigest()


def _runtime(item):
    args = item["args"]
    root = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "--root"), None)
    return root, item["task_dir"]


def _attributes(item):
    args = item["args"]
    return {"executable": item["exe"], "operation": item["operation"], "runtime": _runtime(item),
            "flags": sorted({a.partition("=")[0] for a in args[1:] if a.startswith("-")}),
            "user": (item["uid"], item["euid"], item["auid"]), "arguments": (args, item["cwd"]),
            "parent": item["parent_exe"], "security": (item["subject"], item["outcome"], item["terminal"])}


def similarity(a, b):
    """(score 0-100, names of the attributes that differ)."""
    left, right = _attributes(a), _attributes(b)
    different = [name for name in WEIGHTS if left[name] != right[name]]
    return 100 - sum(WEIGHTS[name] for name in different), different


def _parents_contradict(a, b):
    return bool(a and b and a != b)


# --- Writing ----------------------------------------------------------------------------------

def _from_row(row):
    item = dict(row)
    item["args"] = json.loads(item["args"])
    item["sample_args"] = json.loads(item["sample_args"])
    item["variables"] = json.loads(item["variables"])
    return item


def _merge_variables(stored, values):
    for name, value in values.items():
        entry = stored.setdefault(name, {"values": [], "more": False})
        if value not in entry["values"]:
            if len(entry["values"]) < VALUES_KEPT:
                entry["values"].append(value)
            else:
                entry["more"] = True
    return stored


def assign(conn, host, sender, learning_id, items):
    """Add executions to their groups, one write per group.

    items are {facts, args, exe, outcome, parent, blocked, count, first, last}. Returns one group per item:
    {id, variable} or None when the server already has GROUP_LIMIT groups.
    """
    merged, order = {}, []
    for item in items:
        d = describe(item["exe"], item["args"], item["facts"], item["outcome"], item["parent"])
        key = (signature(d), d["parent_exe"])
        group = merged.get(key)
        if group is None:
            group = merged[key] = {**d, "count": 0, "first": item["first"], "last": item["last"],
                                   "blocked": item["blocked"], "sample_args": item["args"], "seen": {},
                                   "comm": item["facts"].get("comm"), "score": 100}
        group["count"] += item["count"]
        group["first"], group["last"] = min(group["first"], item["first"]), max(group["last"], item["last"])
        group["blocked"] = group["blocked"] or item["blocked"]
        # A parent that was not seen says nothing about the group (process_learning.UNSEEN_PARENT).
        if group["blocked"] and group["blocked"].startswith("the parent program was not seen"):
            group["blocked"] = None
        _merge_variables(group["seen"], d["variables"])
        order.append(key)

    room = GROUP_LIMIT - conn.execute("SELECT COUNT(*) FROM process_groups WHERE host = ? COLLATE NOCASE",
                                      (host,)).fetchone()[0]
    out = {}
    for key, group in merged.items():
        sig = key[0]
        found, score = None, 0
        for row in conn.execute("SELECT * FROM process_groups WHERE host = ? COLLATE NOCASE AND signature = ?"
                                " AND sender = ?", (host, sig, sender)):
            row = _from_row(row)
            if _parents_contradict(row["parent_exe"], group["parent_exe"]):
                continue
            s = similarity(row, group)[0]
            if s >= STRONG and s > score:
                found, score = row, s
        if found:
            variables = found["variables"]
            for name, entry in group["seen"].items():
                for value in entry["values"]:
                    _merge_variables(variables, {name: value})
                variables[name]["more"] = variables[name]["more"] or entry["more"]
            # A group learned before health checks were recognised was blocked by the general rule alone.
            step = health_checks.step(group["exe"], group["sample_args"])
            cleared = bool(step and not group["blocked"] and group["parent_exe"] in step[1]
                           and (found["blocked"] or "").endswith(("is always kept", "is advised Keep")))
            conn.execute(
                "UPDATE process_groups SET count = count + ?, first_seen = MIN(first_seen, ?),"
                " last_seen = MAX(last_seen, ?), learning_id = ?,"
                " blocked = CASE WHEN ? THEN NULL ELSE COALESCE(?, blocked) END,"
                " parent_exe = COALESCE(parent_exe, ?), similarity = MIN(similarity, ?), variables = ?"
                " WHERE id = ?",
                (group["count"], group["first"], group["last"], learning_id, cleared, group["blocked"],
                 group["parent_exe"],
                 score, json.dumps(variables), found["id"]))
            out[key] = {"id": found["id"], "variable": bool(variables)}
        elif room > 0:
            room -= 1
            new_id = conn.execute(
                "INSERT INTO process_groups(host, sender, learning_id, signature, exe, comm, sample_args, args,"
                " operation, task_dir, cwd, uid, euid, auid, subject, outcome, terminal, parent_exe, blocked,"
                " similarity, variables, count, first_seen, last_seen)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (host, sender, learning_id, sig, group["exe"], group["comm"], json.dumps(group["sample_args"]),
                 json.dumps(group["args"]), group["operation"], group["task_dir"], group["cwd"], group["uid"],
                 group["euid"], group["auid"], group["subject"], group["outcome"], group["terminal"],
                 group["parent_exe"], group["blocked"], group["score"], json.dumps(group["seen"]),
                 group["count"], group["first"], group["last"])).lastrowid
            out[key] = {"id": new_id, "variable": bool(group["seen"])}
        else:
            out[key] = None
    return [out[key] for key in order]


def backfill(conn):
    """Group the patterns learned before groups existed. No pattern is changed beyond its group, or removed."""
    rows = [dict(r) for r in conn.execute("SELECT * FROM process_patterns WHERE group_id IS NULL ORDER BY id")]
    batches = {}
    for r in rows:
        batches.setdefault((r["host"].lower(), r["sender"]), []).append(r)
    for batch in batches.values():
        items = [{"exe": r["exe"], "args": json.loads(r["args"]), "outcome": r["outcome"], "parent": r["parent_exe"],
                  "blocked": r["blocked"], "count": r["count"], "first": r["first_seen"], "last": r["last_seen"],
                  # Patterns did not store the terminal; the blocked reason is the only record of it.
                  "facts": {**{k: r[k] for k in ("uid", "euid", "auid", "cwd", "subject", "comm")},
                            "tty": r["blocked"] == "it was run from a terminal"}} for r in batch]
        groups = assign(conn, batch[0]["host"], batch[0]["sender"], batch[-1]["learning_id"], items)
        conn.executemany("UPDATE process_patterns SET group_id = ? WHERE id = ?",
                         [(g["id"], r["id"]) for r, g in zip(batch, groups) if g])
    return len(rows)


# --- Reading ----------------------------------------------------------------------------------

def _nearest(group, others):
    """The most alike other group of the same program, when it is at least a possible match."""
    best = None
    for other in others:
        if other["id"] == group["id"]:
            continue
        score, different = similarity(group, other)
        if score >= POSSIBLE and (best is None or score > best["score"]):
            best = {"id": other["id"], "score": score, "differs": different,
                    "match": "strong" if score >= STRONG else "possible"}
    return best


def listing(conn, host):
    """The server's groups for the page, the most observed first."""
    groups = [_from_row(r) for r in conn.execute(
        "SELECT * FROM process_groups WHERE host = ? COLLATE NOCASE ORDER BY count DESC, id LIMIT ?", (host, SHOWN))]
    same_program = {}
    for group in groups:
        exe = group["exe"]
        if exe not in same_program:
            same_program[exe] = [_from_row(r) for r in conn.execute(
                "SELECT * FROM process_groups WHERE host = ? COLLATE NOCASE AND exe = ? ORDER BY id DESC LIMIT ?",
                (host, exe, COMPARED))]
    out = []
    for group in groups:
        related = _nearest(group, same_program[group["exe"]])
        advice = recommendations.recommend(group["exe"], group["sample_args"], group["count"], group["parent_exe"],
                                           group["blocked"])
        # The same command also run by another parent or under another security label, not merely failing.
        unusual = any(o["args"] == group["args"] and (o["subject"] != group["subject"] or _parents_contradict(
            o["parent_exe"], group["parent_exe"])) for o in same_program[group["exe"]])
        if advice["decision"] == "Candidate" and unusual:
            advice = {**advice, "decision": "Review", "reason": f"{advice['reason']}, but the same program also ran "
                                                                "with another parent or security context"}
        observations, statuses = [], {}
        for r in conn.execute("SELECT id, args, cwd, count, first_seen, last_seen, status FROM process_patterns"
                              " WHERE group_id = ? ORDER BY last_seen DESC, id DESC LIMIT ?",
                              (group["id"], OBSERVATIONS_SHOWN)):
            item = dict(r)
            item["args"] = json.loads(item["args"])
            item["changed"] = normalise(group["exe"], item["args"], item["cwd"])["positions"]
            del item["cwd"]
            observations.append(item)
        statuses = dict(conn.execute("SELECT status, COUNT(*) FROM process_patterns WHERE group_id = ?"
                                     " GROUP BY status", (group["id"],)).fetchall())
        servers = conn.execute("SELECT COUNT(DISTINCT host COLLATE NOCASE) FROM process_groups WHERE signature = ?",
                               (group["signature"],)).fetchone()[0]
        out.append({
            **{k: group[k] for k in ("id", "exe", "comm", "args", "operation", "task_dir", "cwd", "uid", "euid",
                                     "auid", "subject", "outcome", "terminal", "parent_exe", "similarity",
                                     "variables", "count", "first_seen", "last_seen")},
            "name": posixpath.basename(group["exe"]), "recommendation": advice, "related": related,
            "observations": observations, "statuses": statuses, "servers": servers,
        })
    total = conn.execute("SELECT COUNT(*) FROM process_groups WHERE host = ? COLLATE NOCASE", (host,)).fetchone()[0]
    return {"total": total, "items": out, "thresholds": {"strong": STRONG, "possible": POSSIBLE}}
