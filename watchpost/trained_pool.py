"""The Trained Telemetry Pool: reviewed commands shipped with Watchpost that need not be stored.

The rules are in trained_pool.json beside this file, not in any database, so clearing logs or replacing the database
cannot lose them. Add rows with scripts/ttp_add.py. The database holds only the settings (off, shadow or on, and
what is switched off) and the match counters.

A rule is one command: the program's path and its whole argument list. The one wildcard is <n>, 1 to 10 digits.
This module says which rule a command is. Whether a run may be dropped is decided by process_learning.Screen,
under the same checks as a process exception.
"""

import functools
import json
import posixpath
import re
from pathlib import Path

from .db import audit, now_iso, transaction

PATH = Path(__file__).with_name("trained_pool.json")
NUMBER = "<n>"
SETTINGS_KEY = "trained_pool"
MODES = ("off", "shadow", "on")
DEFAULTS = {"mode": "off", "off_categories": [], "off_rules": []}
_ID = re.compile(r"WP-TTP-[0-9]{4,}")


def _regex(text):
    return re.compile("[0-9]{1,10}".join(re.escape(part) for part in text.split(NUMBER)))


def problems(data):
    """What is wrong with a pool file's contents, as a list of messages."""
    if not isinstance(data, dict) or type(data.get("version")) is not int \
            or not isinstance(data.get("categories"), dict) or not isinstance(data.get("rules"), list):
        return ["the file must hold version (a number), categories (an object) and rules (a list)"]
    out, ids, commands = [], set(), set()
    for name, category in data["categories"].items():
        if not isinstance(category, dict) or not all(isinstance(category.get(k), str) for k in ("title", "why")):
            out.append(f"category {name} needs a title and a why")
    for n, rule in enumerate(data["rules"]):
        if not isinstance(rule, dict):
            out.append(f"rule {n + 1} is not an object")
            continue
        name, exe, args = rule.get("id"), rule.get("exe"), rule.get("args")
        if not isinstance(name, str) or not _ID.fullmatch(name):
            out.append(f"rule {n + 1} needs an id such as WP-TTP-0001")
            continue
        if name in ids:
            out.append(f"{name} is used twice")
        ids.add(name)
        if rule.get("category") not in data["categories"]:
            out.append(f"{name} names a category that is not listed")
        if not isinstance(exe, str) or not exe.startswith("/") or NUMBER in posixpath.basename(exe):
            out.append(f"{name}: exe must be a program's full path, with no {NUMBER} in its name")
        elif not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
            out.append(f"{name}: args must be the whole argument list")
        elif (exe, tuple(args)) in commands:
            out.append(f"{name} repeats an earlier command")
        else:
            commands.add((exe, tuple(args)))
    return out


class Pool:
    """One pool file, indexed. A file that cannot be read or is not valid holds no rules, so everything is kept."""

    def __init__(self, path):
        self.version, self.categories, self.rules, self.error = 0, {}, [], None
        self.exact, self.wild, self.names = {}, {}, set()
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.error = f"{Path(path).name} cannot be read: {exc}"
            return
        found = problems(data)
        if found:
            self.error = f"{Path(path).name}: " + "; ".join(found[:5])
            return
        self.version, self.categories, self.rules = data["version"], data["categories"], data["rules"]
        for rule in self.rules:
            exe, args = rule["exe"], rule["args"]
            name = posixpath.basename(exe)
            self.names.add(name)
            if NUMBER in exe or any(NUMBER in a for a in args):
                self.wild.setdefault((name, len(args)), []).append(
                    (_regex(exe), [_regex(a) for a in args], rule))
            else:
                self.exact[exe, tuple(args)] = rule

    def wants(self, exe):
        """Whether any rule names this program: a cheap test before the records are read."""
        return posixpath.basename(exe or "") in self.names

    def match(self, exe, args):
        """The rule for this command, or None."""
        exe, args = exe or "", tuple(args or ())
        rule = self.exact.get((exe, args))
        if rule:
            return rule
        for exe_pattern, arg_patterns, rule in self.wild.get((posixpath.basename(exe), len(args)), ()):
            if exe_pattern.fullmatch(exe) and all(p.fullmatch(a) for p, a in zip(arg_patterns, args)):
                return rule
        return None


@functools.lru_cache(maxsize=4)
def _read(path):
    return Pool(path)


def load():
    """The shipped pool, read once. A changed file is read at the next start."""
    return _read(str(PATH))


def enabled(rule, settings):
    return rule["category"] not in settings["off_categories"] and rule["id"] not in settings["off_rules"]


def load_settings(conn):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (SETTINGS_KEY,)).fetchone()
    stored = json.loads(row["value"]) if row else {}
    return {**DEFAULTS, **stored}


def save_settings(conn, actor, data):
    """Change the settings given in `data`."""
    settings = load_settings(conn)
    if not isinstance(data, dict) or set(data) - set(DEFAULTS):
        raise ValueError(f"settings must be an object with any of {', '.join(DEFAULTS)}")
    settings.update(data)
    if settings["mode"] not in MODES:
        raise ValueError("mode must be off, shadow or on")
    for key in ("off_categories", "off_rules"):
        value = settings[key]
        if not isinstance(value, list) or len(value) > 5000 \
                or not all(isinstance(v, str) and 0 < len(v) <= 100 for v in value):
            raise ValueError(f"{key} must be a list of names")
        settings[key] = sorted(set(value))
    with transaction(conn):
        conn.execute(
            "INSERT INTO settings(key, value, updated_at, updated_by) VALUES (?,?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at,"
            " updated_by = excluded.updated_by", (SETTINGS_KEY, json.dumps(settings), now_iso(), actor))
        audit(conn, actor, "trained_pool_settings", SETTINGS_KEY, settings)
    return settings


def overview(conn):
    """The pool, its settings and what each rule has matched, for the Admin page."""
    pool, settings = load(), load_settings(conn)
    counts = {}
    for r in conn.execute("SELECT rule_id, mode, SUM(matched) AS n, MAX(last_matched) AS last"
                          " FROM trained_pool_stats GROUP BY rule_id, mode"):
        item = counts.setdefault(r["rule_id"], {"shadow": 0, "on": 0, "last": None})
        item[r["mode"]] = r["n"]
        item["last"] = max(item["last"] or "", r["last"])
    none = {"shadow": 0, "on": 0, "last": None}
    rules = [{**rule, **counts.get(rule["id"], none), "enabled": enabled(rule, settings)} for rule in pool.rules]
    categories = []
    for name, category in pool.categories.items():
        mine = [r for r in rules if r["category"] == name]
        categories.append({"name": name, **category, "rules": len(mine), "on": name not in settings["off_categories"],
                           "would_drop": sum(r["shadow"] for r in mine), "dropped": sum(r["on"] for r in mine)})
    hosts = [dict(r) for r in conn.execute(
        "SELECT host, mode, SUM(matched) AS matched, MAX(last_matched) AS last_matched FROM trained_pool_stats"
        " GROUP BY host COLLATE NOCASE, mode ORDER BY 3 DESC")]
    return {"version": pool.version, "error": pool.error, "settings": settings, "categories": categories,
            "rules": rules, "hosts": hosts,
            "totals": {"would_drop": sum(r["shadow"] for r in rules), "dropped": sum(r["on"] for r in rules)}}
