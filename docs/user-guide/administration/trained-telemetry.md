# Trained Telemetry Pool

**Overview**

The **Trained Telemetry Pool** is a list of routine commands, reviewed beforehand and shipped with Watchpost, that do
not need to be stored: package queries, service status checks, kernel setting reads and the like. A new server gets
them without a learning period. It starts **Off**.

**How to access**

**Admin → Trained telemetry** (admins only).

## The three settings

| Setting | What happens |
| --- | --- |
| **Off** | Nothing is matched or dropped. |
| **Shadow** | Matches are counted. Every event is still stored. |
| **On** | Matching events are counted and **not stored**. They cannot be searched or detected later. |

Start with **Preview on stored events**, which shows how much of what you already hold the rules would have dropped.
Then use **Shadow** for a while before **On**. Categories and single rules can be switched off. Your own process
exceptions are separate and keep working whatever the pool is set to.

## What a rule matches

One program path and its whole argument list, on any server, user or folder. Where a number differs between servers
or runs (a snap revision, a port in a check) the rule holds `<n>`, which is 1 to 10 digits.

These are always stored, whatever the rule says:

- a run that failed, or was started from a terminal;
- a program not owned by root alone, deleted, or in a folder users can write to;
- an event on a threat list, or on a watched audit key;
- anything an enabled Sigma rule, promoted search or runtime rule matches;
- an incomplete audit event.

**The limit to accept before turning it on:** someone who runs one of these exact commands in the background, such as
`ss -lntu` or `stat /etc/passwd`, is not logged either.

## Where it works

The Watchpost server filters the events that `auditd` forwarders upload with an API token, before storing them.
Endpoints still send them.

## Adding rows

The rules are in `watchpost/trained_pool.json`, not in a database, so clearing logs cannot remove them. Put the new
commands in a text file, one per line:

```text
dpkg-query -s openssh-server
exe=/usr/bin/systemctl cmd=systemctl is-active cron.service
```

```bash
python scripts/ttp_add.py new-commands.txt --dry-run   # show what would be added
python scripts/ttp_add.py new-commands.txt             # add them
python scripts/ttp_add.py --check                      # check the file
```

The first form of line is looked up in the database, which knows the program's path; a command it has never seen is
listed as not found. The script leaves out commands the advice says to Keep. Restart Watchpost afterwards.

Before adding a row, ask what an intruder gains if that command is never logged. Commands that run other code (shells,
interpreters), download, change accounts, permissions or firewalls do not belong in the pool.
