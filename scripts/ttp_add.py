#!/usr/bin/env python3
"""Add commands to the Trained Telemetry Pool (watchpost/trained_pool.json). No AI is involved.

    python scripts/ttp_add.py FILE                 add the commands listed in FILE
    python scripts/ttp_add.py FILE --dry-run       show what would be added; writes nothing
    python scripts/ttp_add.py --check              check the pool file

Each line of FILE is one command, in either form:

    dpkg-query -s ufw                              (anything after " - entry 12; ..." is ignored)
    exe=/usr/bin/dpkg-query cmd=dpkg-query -s ufw  (a pasted log line)

A line without exe= is looked up in the database, which knows the program's path and exact arguments. The database is
opened read-only. A line that cannot be resolved is listed and left out: nothing is guessed.

Numbers that change between servers or runs are written as <n> (snap revisions, systemd's --deserialize, and the
port in the grep and awk port checks); --exact keeps them as they are.
"""

import argparse
import json
import posixpath
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from watchpost import process_learning, recommendations, trained_pool  # noqa: E402

CATEGORIES = {
    "system_statistics": ("System statistics", "Scheduled collection of load, disk and login statistics.", ("sadc",)),
    "package_queries": ("Read-only package queries", "Asks what is installed. Installs nothing.",
                        ("dpkg", "dpkg-query", "ionice", "nice", "packagekitd", "fwupdmgr")),
    "service_status": ("Service status", "Reads the state of services. Starts and stops nothing.", ("systemctl",)),
    "kernel_and_mounts": ("Kernel and mount settings", "Reads kernel settings and mount options.",
                          ("sysctl", "findmnt")),
    "file_checks": ("File checks", "Reads the owner, mode, content or use of named files.",
                    ("stat", "ls", "find", "md5sum", "fuser", "dirname", "cat")),
    "text_filters": ("Text filters", "Filters the output of another command.",
                     ("grep", "awk", "gawk", "mawk", "sort", "uniq", "wc", "cut")),
    "audit_config_reads": ("Audit configuration reads", "Reads how auditing is set up. Changes nothing.", ()),
    "system_listing": ("Network, process and account listing",
                       "Lists connections, processes, accounts and logins. An intruder may run these too.",
                       ("ss", "netstat", "ps", "getent", "aa-status", "nmcli", "last")),
    "snap_and_desktop": ("Snap and desktop", "Routine work of snap packages and the desktop.",
                         ("snap", "snapd", "snapctl", "snap-confine", "snap-exec", "snap-seccomp",
                          "firmware-notifier", "xdg-user-dirs-update")),
    "boot_and_scheduled": ("Boot and scheduled runs", "Programs systemd and cron start on their own.",
                           ("systemd-executor", "anacron", "run-parts", "mkdir", "nm-dispatcher")),
    "other": ("Other", "Reviewed commands that fit no other group.", ()),
}
_EXPORTED = re.compile(r"\s+\S+\s+entry\s+\d.*$")   # " — entry 12, 13; AI 100%", however the dash was encoded
_ESCAPE = re.compile(r'\\([nt\\"])')
_SPACES = re.compile(r"[ \t]+")
_REVISION = re.compile(r"(?<![\w.])(/snap/[a-z0-9-]+)/\d+(?=/)")


def category_of(exe, args):
    if any(a.startswith(("/etc/audit", "/sbin/audit", "/sbin/aureport")) for a in args[1:]):
        return "audit_config_reads"
    name = posixpath.basename(exe)
    if name.startswith("systemd-") or "generator" in name or "generator" in args[0]:
        return "boot_and_scheduled"
    return next((key for key, (_, _, names) in CATEGORIES.items() if name in names), "other")


def generalise(exe, args):
    """The command with the numbers that differ between servers or runs replaced by <n>."""
    def revisions(text):
        return _REVISION.sub(lambda m: f"{m[1]}/{trained_pool.NUMBER}", text)

    name, out = posixpath.basename(exe), [revisions(a) for a in args]
    if name == "systemd-executor":
        for i in range(1, len(out)):
            if out[i - 1] == "--deserialize" and out[i].isdigit():
                out[i] = trained_pool.NUMBER
    if name == "grep":
        out = [re.sub(r"^(\[\^0-9\])\d+ $", rf"\g<1>{trained_pool.NUMBER} ", a) for a in out]
    if name in ("awk", "gawk", "mawk"):
        out = [re.sub(r"/:\d+\$/", f"/:{trained_pool.NUMBER}$/", a) for a in out]
    return revisions(exe), out


def read_line(line):
    """(program path or None, command) of one input line, or None for a blank line or a comment."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    pasted = process_learning._PASTED_COMMAND.search(line)
    if pasted:
        exe = process_learning._PASTED_EXE.search(line)
        return exe and exe[1], pasted[1]
    return None, _EXPORTED.sub("", line)


def known_commands(db):
    """command text -> {(exe, args)} for everything the database has seen run."""
    known = {}

    def add(exe, args):
        if exe:
            known.setdefault(process_learning._command(args), set()).add((exe, tuple(args)))

    with closing(sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        for row in conn.execute("SELECT exe, args FROM process_patterns"):
            add(row["exe"], json.loads(row["args"]))
        for row in conn.execute("SELECT * FROM events WHERE syscall IN ('execve', 'execveat')"
                                " GROUP BY exe, cmdline"):
            facts = process_learning.facts(dict(row))
            if facts:
                add(facts["exe"], facts["args"])
    return known


def resolve(exe, command, known):
    """The (exe, args) pairs one input line means. An export writes a newline as \\n and a backslash twice."""
    unescaped = _ESCAPE.sub(lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), command)
    for text in (command, unescaped):
        found = {(e, a) for e, a in known.get(text[:2000], ()) if exe in (None, e)}
        if found:
            return sorted(found)
    # A pasted export can squeeze runs of spaces inside a script: accept one command that differs only there.
    squeezed = {_SPACES.sub(" ", text[:2000]) for text in (command, unescaped)}
    found = {(e, a) for text, runs in known.items() if _SPACES.sub(" ", text) in squeezed
             for e, a in runs if exe in (None, e)}
    if len(found) == 1:
        return sorted(found)
    # Not in the database: with the path given, a command without quotes splits in one way only.
    return [(exe, tuple(command.split(" ")))] if exe and not set('"\\') & set(command) else []


def dump(data):
    """The file's text, one rule per line so that a change reads as one line in git."""
    categories = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in data["categories"].items())
    rules = ",\n".join(f"  {json.dumps(r)}" for r in data["rules"])
    return (f'{{"version": {data["version"]},\n "categories": {{\n{categories}\n }},\n'
            f' "rules": [\n{rules}\n ]}}\n')


def add(data, commands, category=None, exact=False, skip=()):
    """Append the new rules to `data`. Returns (added rules, [(command, why it was left out)])."""
    pool_rules = data["rules"]
    have = {(r["exe"], tuple(r["args"])) for r in pool_rules}
    number = max((int(r["id"].rsplit("-", 1)[1]) for r in pool_rules), default=0)
    version = data["version"] + 1
    added, left_out = [], []
    for exe, args in commands:
        args = list(args)
        shown = process_learning._command(args)
        why = recommendations.keep_reason(exe, args)
        if posixpath.basename(exe) in skip:
            why = "skipped by --skip"
        elif not why and (not exe.startswith("/") or process_learning._writable(exe)):
            why = "the program is not in a system folder"
        if why:
            left_out.append((shown, why))
            continue
        if not exact:
            exe, args = generalise(exe, args)
        if (exe, tuple(args)) in have:
            continue
        have.add((exe, tuple(args)))
        number += 1
        name = category or category_of(exe, args)
        title, reason, _ = CATEGORIES.get(name, (name, "Reviewed commands.", ()))
        data["categories"].setdefault(name, {"title": title, "why": reason})
        added.append({"id": f"WP-TTP-{number:04d}", "category": name, "exe": exe, "args": args, "added": version})
    if added:
        pool_rules.extend(added)
        data["version"] = version
    return added, left_out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", type=Path, nargs="?", help="a text file with one command per line")
    p.add_argument("--db", type=Path, default=ROOT / "data" / "watchpost.db", help="database to look commands up in")
    p.add_argument("--pool", type=Path, default=trained_pool.PATH, help="the pool file to change")
    p.add_argument("--category", help="put every new rule in this category")
    p.add_argument("--skip", action="append", default=[], metavar="PROGRAM", help="leave out this program's rows")
    p.add_argument("--exact", action="store_true", help="do not replace changing numbers with <n>")
    p.add_argument("--dry-run", action="store_true", help="show what would be added")
    p.add_argument("--check", action="store_true", help="check the pool file")
    args = p.parse_args(argv)
    if not args.check and not args.file:
        p.error("give a file of commands, or --check")

    if args.pool.is_file():
        data = json.loads(args.pool.read_text(encoding="utf-8"))
        found = trained_pool.problems(data)
        if found:
            sys.exit("The pool file is not valid:\n  " + "\n  ".join(found))
    elif args.check:
        sys.exit(f"No pool file at {args.pool}")
    else:
        data = {"version": 0, "categories": {}, "rules": []}
    if args.check:
        print(f"{args.pool.name} is valid: version {data['version']}, {len(data['rules'])} rules.")
        return

    known = known_commands(args.db) if args.db.is_file() else {}
    if not known:
        print(f"No commands found in {args.db}: only lines with exe= can be added.")
    commands, unresolved = [], []
    for line in args.file.read_text(encoding="utf-8", errors="replace").splitlines():
        read = read_line(line)
        if read:
            found = resolve(*read, known)
            commands += found
            if not found:
                unresolved.append(read[1])
    added, left_out = add(data, commands, args.category, args.exact, set(args.skip))
    for rule in added:
        print(f"{rule['id']} {rule['category']:20} {process_learning._command([rule['exe'], *rule['args'][1:]])[:120]!s}")
    for command, why in left_out:
        print(f"LEFT OUT ({why}): {command[:120]!r}")
    for command in unresolved:
        print(f"NOT FOUND: {command[:120]!r}")
    print(f"{len(added)} new rules, {len(left_out)} left out, {len(unresolved)} not found.")
    if added and not args.dry_run:
        found = trained_pool.problems(data)
        if found:
            sys.exit("Not written:\n  " + "\n  ".join(found))
        args.pool.write_text(dump(data), encoding="utf-8", newline="\n")
        print(f"Wrote {args.pool} (version {data['version']}). Restart Watchpost to use it.")


if __name__ == "__main__":
    main()
