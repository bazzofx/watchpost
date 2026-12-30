"""Keep, Review or Candidate: advice on which process executions are safe to stop storing.

The table is process_recommendations.json (read at start). Keep is enforced: such an execution is always stored,
whatever an exception says. Review and Candidate only guide the person approving. Nothing is ever approved by it.
Precedence: Keep, then Review, then Candidate. A program the table does not name is Review.
"""

import json
import posixpath
import re
from pathlib import Path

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
    # Both the program and the name it was called by: /bin/sh runs dash, iptables runs xtables-nft-multi.
    names = _names(exe) | _names(args[0] if args else "")
    return [r for r in TABLE["rules"] if names.intersection(r["processes"])
            and (not r.get("argument") or r["argument"] in args[1:])]


def keep_reason(exe, args):
    """Why the table says this command is always stored, or None."""
    rule = next((r for r in _rules(exe, args) if r["decision"] == "Keep"), None)
    return f"{rule['category'].lower()} is always kept" if rule else None


def recommend(exe, args, count, parent_exe=None, blocked=None):
    """{decision, reason} for one learned pattern. `blocked` is why it can never be suppressed."""
    reason = blocked or keep_reason(exe, args)
    if reason:
        return {"decision": "Keep", "reason": reason}
    rules = _rules(exe, args)
    rule = min(rules, key=lambda r: ORDER.index(r["decision"]), default=None)
    if rule is None:
        return {"decision": TABLE["default_decision"], "reason": "not in the recommendation table"}
    category = rule["category"].lower()
    if rule["decision"] != "Candidate":
        return {"decision": rule["decision"], "reason": category}
    if not exe.startswith(SYSTEM_DIRS):
        return {"decision": "Review", "reason": f"{category}, but not installed in a system folder"}
    if _names(parent_exe).intersection(SERVERS):
        return {"decision": "Review", "reason": f"{category}, but started by {posixpath.basename(parent_exe)}"}
    if count < 2:
        return {"decision": "Review", "reason": f"{category}, seen only once"}
    return {"decision": "Candidate", "reason": category}


def guide():
    """The table for the page: one row per rule, Keep first."""
    return [{"decision": r["decision"], "category": r["category"],
             "processes": [f"{p} {r['argument']}" if r.get("argument") else p for p in r["processes"]]}
            for r in sorted(TABLE["rules"], key=lambda r: ORDER.index(r["decision"]))]
