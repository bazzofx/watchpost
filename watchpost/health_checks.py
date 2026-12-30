"""Health checks that may be suppressed although their program is normally always kept.

A container healthcheck `pg_isready -U postgres` is three executions: `/bin/sh -c`, the Perl wrapper that
Debian installs as pg_isready, and the real program. Each is recognised only in one exact form, started by the
expected parent, in the background, under the expected security label. Anything else keeps the normal rule.

The shell's parent is runc, or the containerd shim that ran a `runc exec` in the same upload
(process_learning.Screen._vouched).

What the audit log cannot show, and no rule here can check: whether the check succeeded (auditd records that the
program started, not how it ended), which container ran it, the environment it ran with, and whether it was
Docker or someone else who asked for this same command.

Only an exception approved from what was learned on one server can use this (process_learning.py), and it then
also requires the same parent. A manual exception never can.
"""

import re

NAME = "PostgreSQL readiness check"
TAG = "Health check event"
SUBJECT = "docker-default"
UNSET = 4294967295

_PG_ISREADY = re.compile(r"/usr/lib/postgresql/[0-9]{1,2}/bin/pg_isready")
_USER = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_OPTIONS = {"-U": _USER, "-d": _USER, "-h": re.compile(r"localhost|127\.0\.0\.1"),
            "-p": re.compile(r"[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}")}


def _options(args):
    """pg_isready's arguments in the only forms accepted: -U -d -h -p with a plain value, and -q, once each."""
    seen, rest = set(), list(args)
    while rest:
        option = rest.pop(0)
        if option in seen:
            return False
        seen.add(option)
        if option == "-q":
            continue
        pattern = _OPTIONS.get(option)
        if pattern is None or not rest or not pattern.fullmatch(rest.pop(0)):
            return False
    return True


def step(exe, args):
    """(what this is, the parents it is expected from) when the command has a health check's form, or None."""
    exe, args = exe or "", list(args or [])
    if exe in ("/usr/bin/dash", "/bin/dash") and len(args) == 3 and args[:2] == ["/bin/sh", "-c"]:
        # One space between words, so a quote, a variable, a second command or a newline fits no pattern.
        words = args[2].split(" ")
        if words[0] == "pg_isready" and _options(words[1:]):
            return "shell", ("/usr/sbin/runc", "/usr/bin/runc")
    elif exe == "/usr/bin/perl" and args[:2] == ["/usr/bin/perl", "/usr/bin/pg_isready"] and _options(args[2:]):
        return "wrapper", ("/usr/bin/dash", "/bin/dash")
    elif _PG_ISREADY.fullmatch(exe) and args[:1] == [exe] and _options(args[1:]):
        return "program", ("/usr/bin/dash", "/bin/dash")
    return None


def context_ok(uid, euid, auid, subject, terminal, outcome):
    """The background of a container healthcheck: no login, no terminal, Docker's label, one user."""
    return (uid is not None and uid == euid and auid == UNSET and subject == SUBJECT and not terminal
            and outcome == "success")


def recognised(exe, args, parent, uid, euid, auid, subject, terminal, outcome):
    """Whether this execution is a health check step in its expected context."""
    found = step(exe, args)
    return bool(found) and parent in found[1] and context_ok(uid, euid, auid, subject, terminal, outcome)
