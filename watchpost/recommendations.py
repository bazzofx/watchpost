"""Keep, Review or Candidate: advice on which process executions are safe to stop storing.

None of it is enforced. An admin may exclude a Keep command after confirming (process_learning.py).

The table is process_recommendations.json (read at start). An exception made without that
confirmation never drops a Keep command, except a health check recognised in its context (health_checks.py).
Nothing is ever approved by the table.
Precedence: Keep, then Review, then Candidate. A program the table does not name is Review.
A Keep rule matches the program or the name it was called by. A Candidate rule needs the program itself and, where
it gives a pattern, arguments that match it. Tags describe an execution and never change the decision.
"""

import json
import posixpath
import re
from pathlib import Path

from . import health_checks

TABLE = json.loads(Path(__file__).with_name("process_recommendations.json").read_text(encoding="utf-8"))
ORDER = ("Keep", "Review", "Candidate")
# A program outside these folders is not the one the table means, whatever its name.
SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/")
# Ordinary programs that are unexpected when one of these starts them.
SERVERS = ("nginx", "apache2", "apache", "httpd", "php", "php-fpm", "node", "java", "mysqld", "mariadbd")


def _names(path):
    """A program's names in the table: as written, and without a version (python3.12 -> python)."""
    name = posixpath.basename(path or "")
    return {name, re.sub(r"(?<=\D)-?\d+(\.\d+)*$", "", name)}


def _rules(exe, args):
    """The rules that name this execution."""
    program = _names(exe)
    # Both the program and the name it was called by: /bin/sh runs dash, iptables runs xtables-nft-multi.
    either = program | _names(args[0] if args else "")
    if "killall5" in program and args and posixpath.basename(args[0]) == "pidof":
        program = program | {"pidof"}   # the one program that is another by the name it is called
    return [r for r in TABLE["rules"]
            if (program if r["decision"] == "Candidate" else either).intersection(r["processes"])]


def keep_reason(exe, args):
    """Why the table says this command is always stored, or None."""
    rule = next((r for r in _rules(exe, args) if r["decision"] == "Keep"), None)
    return f"{rule['category'].lower()} is advised Keep" if rule else None


def _tags(rules):
    return list(dict.fromkeys(t for r in rules for t in r["tags"])) or list(TABLE["default_tags"])


def _plain_arguments(rule, args):
    return "arguments" not in rule or all(args[1:]) and re.fullmatch(rule["arguments"], "\0".join(args[1:])) is not None


def recommend(exe, args, count, parent_exe=None, blocked=None):
    """{decision, reason, tags, global_rule, health} for one learned pattern.

    `blocked` is why excluding it is advised against. global_rule is the general rule a recognised health check is
    an exception to; health says whether this is a recognised one.
    """
    rules = _rules(exe, args)
    step = health_checks.step(exe, args)
    health = bool(step) and not blocked and parent_exe in step[1]
    kept = blocked or (None if health else keep_reason(exe, args))

    def answer(decision, reason, tags=None, global_rule=None):
        return {"decision": decision, "reason": reason, "tags": tags or _tags(rules), "global_rule": global_rule,
                "health": health}

    if kept:
        return answer("Keep", kept)
    if health:
        general = keep_reason(exe, args)
        reason = (f"recognised {health_checks.NAME}, started by {posixpath.basename(parent_exe)} in the "
                  "background. Whether it succeeded and which container ran it are not recorded")
        if count < 2:
            return answer("Review", f"{reason}. Seen only once", [health_checks.TAG], general)
        return answer("Candidate", reason, [health_checks.TAG], general)
    rule = min(rules, key=lambda r: ORDER.index(r["decision"]), default=None)
    if rule is None:
        return answer(TABLE["default_decision"], "not in the recommendation table")
    category = rule["category"].lower()
    if rule["decision"] != "Candidate":
        return answer(rule["decision"], category)
    if not _plain_arguments(rule, args):
        return answer("Review", f"{category}, but with arguments that are not the routine form")
    if not exe.startswith(SYSTEM_DIRS):
        return answer("Review", f"{category}, but not installed in a system folder")
    if _names(parent_exe).intersection(SERVERS):
        return answer("Review", f"{category}, but started by {posixpath.basename(parent_exe)}")
    if count < 2:
        return answer("Review", f"{category}, seen only once")
    return answer("Candidate", category)


def guide():
    """The table for the page: one row per rule, Keep first."""
    return [{"decision": r["decision"], "category": r["category"], "tags": r["tags"],
             "processes": [f"{p} (routine arguments only)" if "arguments" in r else p for p in r["processes"]]}
            for r in sorted(TABLE["rules"], key=lambda r: ORDER.index(r["decision"]))]
