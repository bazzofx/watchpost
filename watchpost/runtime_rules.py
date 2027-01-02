"""Runtime detections on Linux auditd events, modelled on Falco's rules (docs/RUNTIME-DETECTION.md).

This is not Falco and reads no Falco rule files: it borrows how Falco writes a rule (a cheap filter first,
named lists, exceptions) and applies it to the fields auditd.py already stores. Only events that came from
auditd are looked at (they have an `audit_id`), so web requests and other logs never reach these rules.

A rule is a list of conditions, all of which must hold. Each condition is a function (event, params) that
returns (field, value, meaning) when it holds and None when it does not, so the same definition detects,
explains an alert and says why an event did not match.

The rules are off until runtime detection is turned on (set_enabled), as the OWASP CRS rules are. There are two
collections, each with its own switch: "host" (auditd) and "docker" (the Docker collector). The rest of the Falco
rule set is in falco_rules.py.
"""

import functools
import ipaddress
import json
import posixpath
import re
from collections import defaultdict
from datetime import timedelta

from .attack import techniques
from .auditd import UNSET
from .db import audit, iso, now_iso, parse_iso, transaction, utcnow

PREFIX = "runtime_"
SETTINGS_KEYS = {"host": "runtime_detection", "docker": "docker_detection"}
LABELS = {"host": "Runtime detection", "docker": "Docker detection"}
PARENT_DAYS = 7      # how far back a parent's program start is looked for
TYPES = ("process_start", "file_access", "other")
# The auditd columns these rules read. scan_events does not load them for the other rules.
FIELDS = ("audit_id", "category", "operation", "syscall", "exe", "cmdline", "pid", "ppid", "auid",
          "effective_user", "cwd", "file_path", "audit_key", "tty", "related_paths", "dest_ip", "dest_port")
SHOWN = 300          # characters of one matched value in an explanation
TEST_LIMIT = 20000   # most events one test reads
TEST_SHOWN = 100     # most matches one test returns
TEST_STATUS = ("Testing: passes its synthetic positive and negative scenarios; "
               "not yet validated against a real attack.")

# --- Conditions -------------------------------------------------------------------------------

_ARG = re.compile(r'"([^"]*)"|(\S+)')
_VERSION = re.compile(r"[\d.]+$")
_WRITES = ("File Created", "File Modified", "File Replaced", "File Renamed", "Link Created")
_MULTI_CALL = ("busybox", "xtables-nft-multi", "xtables-legacy-multi")
_NOISE_FILE = re.compile(r"(?:\.sw[a-z]|~|/4913)$")   # editor swap, backup and probe files


def _prepare(params):
    """The params as the conditions read them: lists lower-cased once, not once for every event."""
    return {k: tuple(v.lower() for v in value) if k in LIST_PARAMS or k == "ignore_users" else value
            for k, value in params.items()}


def _args(event):
    return [quoted or bare for quoted, bare in _ARG.findall(event.get("cmdline") or "")]


@functools.lru_cache(maxsize=4096)
def _base(path):
    return posixpath.basename(path).lower()


@functools.lru_cache(maxsize=4096)
def _unversioned(name):
    return _VERSION.sub("", name) or name


def program(event):
    """The executable's name without its version: /usr/bin/python3.11 is python."""
    name = _base(event.get("exe") or "")
    if name in _MULTI_CALL:   # one binary under many names: the name it was run as says which tool it is
        name = _base(next(iter(_args(event)), name))
    return _unversioned(name)


def _names(event):
    """The spellings an ignore_programs entry may use."""
    exe = event.get("exe") or ""
    return (program(event), _base(exe), exe.lower())


def _under(path, entries):
    """The entry `path` falls under: one ending in / is a folder, any other is a whole path."""
    path = (path or "").lower()
    for entry in entries:   # lower-cased by _prepare
        if path == entry or (entry[-1:] == "/" and path.startswith(entry)):
            return entry
    return None


def succeeded(event):
    """Auditd and Docker records state the result. A record without one does not show the operation happened."""
    return event.get("outcome") == "success"


def _executed(event, params):
    if event.get("operation") == "Process Executed" and succeeded(event):
        return "operation", "Process Executed", "a program was started"


def _wrote(event, params):
    if event.get("operation") in _WRITES and succeeded(event) \
            and not _NOISE_FILE.search(event.get("file_path") or ""):
        return "operation", event["operation"], "a file was changed"


def _watched(event, params):
    if _under(event.get("file_path"), params["watch_paths"]):
        return "file_path", event["file_path"], "a watched path"


def _program_listed(meaning):
    def condition(event, params):
        if program(event) in params["programs"]:
            return "exe", event["exe"], meaning
    return condition


def _not_ignored_program(event, params):
    if not any(name in params["ignore_programs"] for name in _names(event)):
        return "exe", event.get("exe") or "unknown", "not an excepted program"


def _not_ignored_command(event, params):
    ignored = params["ignore_commands"]
    if not ignored or not any(entry in (event.get("cmdline") or "").lower() for entry in ignored):
        return "cmdline", event.get("cmdline") or "unknown", "not an excepted command"


def _service_account(event, params):
    for field in ("user", "effective_user"):
        if (event.get(field) or "").lower() in params["service_accounts"]:
            return field, event[field], "a service account"


def _no_login(event, params):
    if event.get("auid") in (None, UNSET):
        return "auid", "unset", "no person logged in to start it (a daemon, not a session or a cron job)"


def _logged_in(event, params):
    if event.get("auid") not in (None, UNSET):
        return "auid", event["auid"], "started from a login session, not at boot"


def _from_temp(event, params):
    folders = [p for p in params["watch_paths"] if p.endswith("/")]
    if _under(event.get("exe"), folders):
        return "exe", event["exe"], "the program runs from a temporary folder"
    if program(event) in _SCRIPT_HOSTS:
        script = next((a for a in _args(event)[1:] if not a.startswith("-")), None)
        if script and _under(script, folders):
            return "cmdline", script, "an interpreter runs a script from a temporary folder"


def _not_ignored_path(event, params):
    ignored = params["ignore_paths"]
    seen = [(event.get("exe") or ""), (event.get("file_path") or ""), *_args(event)[1:]]
    if not any(value.lower().startswith(entry) for entry in ignored for value in seen):
        return "ignore_paths", "none matched", "no excepted path"


_SHELLS = ("sh", "bash", "dash", "ash", "zsh", "csh", "tcsh", "ksh")
_SCRIPT_HOSTS = (*_SHELLS, "python", "perl", "ruby", "php", "node")
_NETCATS = ("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd")
# Fixed patterns, bounded repeats: an attacker writes the command line they are matched against.
_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/")
_NETCAT_EXEC = re.compile(r"(?:^|\s)(?:-[a-z]{0,6}[ec]|--exec|--sh-exec|--lua-exec)(?:[\s=]|$)")
_NETCAT_IN_SHELL = re.compile(r"\b(?:nc|ncat|netcat)(?:\.\w+)?\s[^|;&]{0,120}?(?:\s-[a-z]{0,6}[ec]|--exec)\s")


def _reverse_shell(event, params):
    name, command = program(event), (event.get("cmdline") or "").lower()
    if name in _SHELLS:
        if _DEV_TCP.search(command):
            return "cmdline", event["cmdline"], "a shell redirects to /dev/tcp or /dev/udp"
        if _NETCAT_IN_SHELL.search(command) or ("mkfifo" in command and re.search(r"\b(?:nc|ncat|netcat)\b", command)):
            return "cmdline", event["cmdline"], "a shell connects netcat to a command interpreter"
    if name in _NETCATS and _NETCAT_EXEC.search(command):
        return "cmdline", event["cmdline"], "netcat runs a program for whoever connects"
    if name == "socat" and "exec:" in command and ("tcp" in command or "udp" in command):
        return "cmdline", event["cmdline"], "socat joins a network socket to a program"
    if name in ("python", "perl", "ruby", "php") and "socket" in command \
            and any(word in command for word in ("dup2", "pty.spawn", "/bin/sh", "/bin/bash")):
        return "cmdline", event["cmdline"], "an interpreter one-liner joins a socket to a shell"


_HISTORY = (".bash_history", ".zsh_history", ".sh_history")


def _log_removal(event, params):
    logs = [p for p in params["watch_paths"] if p.endswith("/")]
    hit = lambda path: bool(_under(path, logs)) or (path or "").endswith(_HISTORY)
    if event.get("operation") == "File Deleted" and succeeded(event) and hit(event.get("file_path")):
        return "file_path", event["file_path"], "a log or shell history file was deleted"
    if not _executed(event, params):
        return None
    name, args = program(event), _args(event)[1:]
    if name in ("rm", "shred", "truncate", "wipe", "unlink") or (name == "find" and "-delete" in args):
        if any(hit(a) for a in args):
            return "cmdline", event["cmdline"], "a command removes or empties logs or shell history"
    if name == "journalctl" and any(a.startswith("--vacuum") for a in args):
        return "cmdline", event["cmdline"], "a command discards journal entries"


def _tool_stopped(event, params):
    services = params["security_services"]
    if event.get("operation") == "Service Stopped" and succeeded(event) and (event.get("unit") or "").lower() in services:
        return "unit", event["unit"], "a logging or security service stopped"
    if not _executed(event, params):
        return None
    name, args = program(event), [a.lower() for a in _args(event)[1:]]
    if name == "auditctl" and ("-D" in _args(event) or args[:2] == ["-e", "0"]):
        reason = "auditing was switched off or its rules removed"
    elif name == "systemctl" and {"stop", "disable", "mask", "kill"} & set(args) \
            and any(a.removesuffix(".service") in services for a in args):
        reason = "a logging or security service was told to stop"
    elif (name == "ufw" and "disable" in args) or (name == "setenforce" and args[:1] == ["0"]):
        reason = "a protection was switched off"
    elif (name in ("iptables", "ip6tables") and _args(event)[1:] in (["-F"], ["--flush"])) \
            or (name == "nft" and args[:2] == ["flush", "ruleset"]):
        reason = "every firewall rule was removed"
    else:
        return None
    return "cmdline", event["cmdline"], reason


def _module_loaded(event, params):
    if event.get("operation") == "Kernel Module Loaded" and succeeded(event):
        return "operation", event["operation"], "a kernel module was loaded"


# --- Rules ------------------------------------------------------------------------------------

_SERVICE_ACCOUNTS = ["www-data", "apache", "nginx", "httpd", "tomcat", "nobody", "postgres", "mysql", "redis",
                     "mongodb", "node", "uid:33"]
_TEMP = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"]
_EXEC_FIELDS = ("operation", "exe", "cmdline", "user", "effective_user", "auid")
_FILE_FIELDS = ("operation", "file_path", "exe")


def _command(event):
    return event.get("exe") or "unknown program"


def _path(event):
    return event.get("file_path") or event.get("unit") or event.get("exe") or "unknown"


def _rule(rule_id, name, severity, technique_ids, falco, description, rationale, fields, conditions, params,
          subject=_command, needs="execve"):
    return {"id": PREFIX + rule_id, "name": name, "description": description, "severity": severity,
            "techniques": techniques(*technique_ids), "params": {**params, "ignore_users": []},
            "falco": falco, "rationale": rationale, "fields": fields, "conditions": conditions, "subject": subject,
            "needs": needs, "operations": {"execve": ("Process Executed",), "watch": _WRITES,
                                            "module watch": ("Kernel Module Loaded",)}.get(needs, ())}


def _exec_params(**extra):
    return {**extra, "ignore_programs": [], "ignore_commands": [], "window_seconds": 300}


def _file_rule(rule_id, name, severity, technique_ids, falco, description, rationale, paths, ignored=()):
    return _rule(rule_id, name, severity, technique_ids, falco, description, rationale, _FILE_FIELDS,
                 [_wrote, _watched, _not_ignored_program],
                 {"watch_paths": paths, "ignore_programs": list(ignored), "window_seconds": 300},
                 subject=_path, needs="watch")


_COMMON = (_not_ignored_program, _not_ignored_command)

RULES = [
    _rule("service_shell", "Shell started by a service account", "high", ["T1059.004"],
          "Run shell untrusted (falco_rules.yaml); adapted: the account stands in for the parent process",
          "Fires when a shell starts under an account in `service_accounts` with no login session behind it, "
          "as when a web or database service runs a command.",
          "A service serving requests rarely needs a shell; an attacker with code execution in it usually does.",
          _EXEC_FIELDS, [_executed, _program_listed("a shell"), _service_account, _no_login, *_COMMON],
          _exec_params(programs=list(_SHELLS), service_accounts=list(_SERVICE_ACCOUNTS))),
    _rule("service_tool", "Interpreter or network tool run by a service account", "high", ["T1059"],
          "Web Server Spawned Suspicious Child Process (falco-sandbox_rules.yaml); adapted",
          "Fires when an interpreter, downloader or network tool starts under a service account with no login "
          "session.",
          "Downloading a second stage or scripting are the usual next steps after exploiting a service.",
          _EXEC_FIELDS, [_executed, _program_listed("an interpreter or network tool"), _service_account, _no_login,
                         *_COMMON],
          _exec_params(programs=["python", "perl", "ruby", "nc", "ncat", "netcat", "nc.traditional", "nc.openbsd",
                                 "socat", "curl", "wget", "nmap", "telnet", "ssh"],
                       service_accounts=list(_SERVICE_ACCOUNTS))),
    _rule("service_sudo", "sudo or su used by a service account", "high", ["T1548.003"],
          "System user interactive (falco_rules.yaml); adapted",
          "Fires when a service account with no login session runs sudo or su.",
          "A service has no reason to raise its own privileges.",
          _EXEC_FIELDS, [_executed, _program_listed("a program that changes user"), _service_account, _no_login,
                         *_COMMON],
          _exec_params(programs=["sudo", "su", "pkexec", "doas"], service_accounts=list(_SERVICE_ACCOUNTS))),
    _rule("temp_execution", "Program run from a temporary folder", "medium", ["T1059"],
          "Execution from /dev/shm (falco_rules.yaml); extended to /tmp and /var/tmp",
          "Fires when a program, or a script given to an interpreter, runs from a folder in `watch_paths`.",
          "Anyone can write to these folders, so dropped payloads are often run from them.",
          ("operation", "exe", "cmdline"), [_executed, _from_temp, _not_ignored_path, *_COMMON],
          _exec_params(watch_paths=list(_TEMP),
                       ignore_paths=["/tmp/apt-dpkg-install-", "/tmp/apt-key-gpghome."])),
    _rule("reverse_shell", "Reverse shell command", "critical", ["T1059.004"],
          "Netcat/Socat Remote Code Execution on Host and Reverse Shell from Web Server "
          "(falco-sandbox_rules.yaml); adapted to the command line",
          "Fires on a command line that joins a network connection to a shell: /dev/tcp redirection, netcat -e, "
          "socat exec, or an interpreter one-liner with a socket and a shell.",
          "These command forms exist to hand a shell to another machine. It shows the command, not that a "
          "connection was made: auditd network connects are not collected.",
          ("operation", "exe", "cmdline"), [_executed, _reverse_shell, *_COMMON], _exec_params()),
    _rule("log_tampering", "Logs or shell history removed", "high", ["T1685.006", "T1070"],
          "Clear Log Activities and Delete or rename shell history (falco rules); adapted",
          "Fires when a log under `watch_paths` or a shell history file is deleted, or a command removes or empties "
          "one. File deletions are only seen if your auditd rules watch those paths; the shipped rules do not, "
          "so by default this relies on recorded commands.",
          "Removing records of what happened is a common last step of an intrusion.",
          ("operation", "file_path", "cmdline"), [_log_removal, *_COMMON],
          _exec_params(watch_paths=["/var/log/"]) | {"ignore_programs": ["logrotate", "rsyslogd",
                                                                          "systemd-journald"]},
          subject=_path),
    _rule("security_tool_stopped", "Logging or security tool stopped", "high", ["T1685"],
          "No upstream rule; uses Falco's named-list and exception approach",
          "Fires when a service in `security_services` stops and does not start again within `restart_seconds`, or "
          "a command switches off auditing, the firewall or SELinux.",
          "Attackers blind the host before acting. A shutdown or an upgrade that restarts the service stays quiet.",
          ("operation", "unit", "cmdline"), [_tool_stopped, *_COMMON],
          _exec_params(security_services=["auditd", "rsyslog", "ufw", "firewalld", "apparmor", "fail2ban",
                                          "watchpost-shipper", "watchpost-egress"])
          | {"restart_seconds": 300},
          subject=_path, needs="service records"),
    _file_rule("ssh_authorized_keys", "SSH authorized keys changed", "high", ["T1098.004"],
               "Adding ssh keys to authorized_keys (falco-incubating_rules.yaml)",
               "Fires when an authorized_keys file is written.",
               "An added key gives a way back in that survives a password change.",
               ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2"]),
    _file_rule("cron_change", "Cron job added or changed", "medium", ["T1053.003"],
               "Schedule Cron Jobs (falco-incubating_rules.yaml); adapted to watched files",
               "Fires when a crontab or a file in a cron folder is written by something other than the package manager.",
               "Cron is a common way to stay on a server.",
               ["/etc/crontab", "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/",
                "/etc/cron.monthly/", "/var/spool/cron/"], ignored=("dpkg", "rpm")),
    _file_rule("systemd_persistence", "Service or startup file added or changed", "medium", ["T1543.002"],
               "Write below etc (falco-sandbox_rules.yaml); narrowed to startup files",
               "Fires when a systemd unit, init script or rc.local is written by something other than the package "
               "manager.",
               "A new service runs at every boot.",
               ["/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/", "/etc/init.d/",
                "/etc/rc.local"], ignored=("dpkg", "rpm")),
    _file_rule("sudo_policy_change", "Sudo policy changed", "high", ["T1548.003"],
               "Write below etc (falco-sandbox_rules.yaml); narrowed to sudoers",
               "Fires when /etc/sudoers or a file in /etc/sudoers.d is written.",
               "A sudoers line can give an account root with no password.",
               ["/etc/sudoers", "/etc/sudoers.d/"], ignored=("dpkg", "rpm")),
    _file_rule("auth_config_change", "Authentication settings changed", "high", ["T1556"],
               "Write below etc (falco-sandbox_rules.yaml); narrowed to PAM and sshd",
               "Fires when PAM or SSH server settings are written.",
               "Changing how logins are checked can let an attacker in or record passwords.",
               ["/etc/pam.d/", "/etc/pam.conf", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/"],
               ignored=("dpkg", "rpm", "pam-auth-update")),
    _file_rule("identity_file_write", "Account files written by an unusual program", "high", ["T1098"],
               "Write below etc and User mgmt binaries (falco rules); adapted",
               "Fires when /etc/passwd, shadow, group or gshadow is written by a program that is not an account "
               "management tool.",
               "Editing these files directly adds accounts or passwords without the usual records.",
               ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"],
               ignored=("useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "passwd", "chpasswd",
                        "gpasswd", "chage", "chfn", "chsh", "adduser", "addgroup", "deluser", "vipw", "pwck",
                        "grpck", "newusers", "systemd-sysusers", "dpkg", "rpm")),
    _file_rule("loader_preload", "Dynamic loader preload changed", "critical", ["T1574.006"],
               "Write below etc (falco-sandbox_rules.yaml); narrowed to ld.so.preload",
               "Fires when /etc/ld.so.preload is written.",
               "A library listed there is loaded into every program, which rootkits use to hide.",
               ["/etc/ld.so.preload"]),
    _rule("kernel_module_load", "Kernel module loaded from a session", "medium", ["T1547.006"],
          "Linux Kernel Module Injection Detected (falco_rules.yaml); adapted from containers to hosts",
          "Fires when a kernel module is loaded by someone's login session. Modules loaded at boot have no session.",
          "A module runs inside the kernel and can hide anything.",
          ("operation", "file_path", "exe", "auid"), [_module_loaded, _logged_in, _not_ignored_program],
          {"ignore_programs": [], "window_seconds": 300}, subject=_path, needs="module watch"),
]

BY_ID = {r["id"]: r for r in RULES}
BY_ID[PREFIX + "log_tampering"]["operations"] = ("Process Executed", "File Deleted")
# "Service Started" matches no condition; it is what tells a restart from a stop.
BY_ID[PREFIX + "security_tool_stopped"]["operations"] = ("Process Executed", "Service Stopped", "Service Started")

# The authorized_keys rule also covers every user's home folder, which a list of exact paths cannot name.
_HOME_KEYS = re.compile(r"^/home/[^/]+/\.ssh/authorized_keys2?$")


def _ssh_watched(event, params):
    path = event.get("file_path") or ""
    if _HOME_KEYS.match(path) or _under(path, params["watch_paths"]):
        return "file_path", path, "an authorized_keys file"


BY_ID[PREFIX + "ssh_authorized_keys"]["conditions"][1] = _ssh_watched

# --- Parameters -------------------------------------------------------------------------------

# Lists where adding an entry makes a rule skip events, and lists where removing one does.
IGNORE_PARAMS = ("ignore_programs", "ignore_commands", "ignore_paths", "allowed_images", "allowed_subnets")
MATCH_PARAMS = ("watch_paths", "programs", "service_accounts", "security_services", "ports", "parents",
                "capabilities", "api_servers")
LIST_PARAMS = IGNORE_PARAMS + MATCH_PARAMS
HIDING_EDITS = {**{name: "added" for name in IGNORE_PARAMS}, **{name: "removed" for name in MATCH_PARAMS}}
PARAM_SCHEMA = {
    **{name: ("list", 0, 500) for name in IGNORE_PARAMS},
    **{name: ("list", 1, 500) for name in MATCH_PARAMS},
    "restart_seconds": ("int", 10, 86400),
}


def _in_networks(address, entries):
    """Whether an address is in one of the listed addresses or subnets; an unreadable entry matches nothing."""
    try:
        address = ipaddress.ip_address(address or "")
    except ValueError:
        return False
    for entry in entries:
        try:
            if address in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def covers(param, entries, event):
    """rules.covers for these lists: whether `event` matches one of `entries` (already lower-cased)."""
    if param == "ignore_programs":
        return any(name in entries for name in _names(event))
    if param == "ignore_commands":
        return any(e in (event.get("cmdline") or "").lower() for e in entries)
    if param == "programs":
        return program(event) in entries
    if param == "service_accounts":
        return any((event.get(f) or "").lower() in entries for f in ("user", "effective_user"))
    if param in ("api_servers", "allowed_subnets"):
        return _in_networks(event.get("dest_ip"), entries)
    if param == "ports":
        return str(event.get("dest_port")) in entries
    if param == "parents":
        return bool(event.get("parent_exe")) and program({"exe": event["parent_exe"]}) in entries
    if param in ("capabilities", "allowed_images"):
        box = event.get("container") or {}
        values = box.get("cap_add") or [] if param == "capabilities" else [box.get("image") or ""]
        return any(v.lower() in entries for v in values)
    if param == "security_services":
        return (event.get("unit") or "").lower() in entries
    values = [(event.get(f) or "").lower() for f in ("exe", "file_path")] + [a.lower() for a in _args(event)[1:]]
    return any(v == e or (v.startswith(e) and (param == "ignore_paths" or e.endswith("/")))
               for e in entries for v in values if v)


def is_runtime(identifier):
    return isinstance(identifier, str) and identifier in BY_ID


# --- Detection --------------------------------------------------------------------------------

def explain(rule_id, event, params):
    """(matched [(field, value, meaning)], None) when the rule matches the event, else (matched so far,
    the name of the condition that failed)."""
    return _explain(rule_id, event, _prepare(params))


def _explain(rule_id, event, params):
    """explain() with params already prepared."""
    if not _ours(BY_ID[rule_id], event) or event.get("event_type") not in TYPES:
        return [], "not Docker telemetry" if BY_ID[rule_id]["collection"] == "docker" else "not auditd telemetry"
    matched = []
    for condition in BY_ID[rule_id]["conditions"]:
        found = condition(event, params)
        if not found:
            return matched, getattr(condition, "failed", None) or _FAILED.get(condition.__name__,
                                                                             "the program is not in `programs`")
        matched.append(found)
    return matched, None


_FAILED = {
    "_executed": "not a successful program start", "_wrote": "not a successful file change",
    "_watched": "the path is not in `watch_paths`", "_ssh_watched": "not an authorized_keys file",
    "_not_ignored_program": "the program is in `ignore_programs`",
    "_not_ignored_command": "the command matches `ignore_commands`", "_not_ignored_path": "a path is in `ignore_paths`",
    "_service_account": "the account is not in `service_accounts`",
    "_no_login": "a login session started it (auid is set)", "_logged_in": "no login session (auid is unset)",
    "_from_temp": "nothing runs from a folder in `watch_paths`", "_reverse_shell": "no reverse shell form in the command",
    "_log_removal": "no log or history removal", "_tool_stopped": "no listed service or protection was stopped",
    "_module_loaded": "not a successful kernel module load",
}


def _ours(rule, event):
    """Host rules read auditd events, and the sensor's where a rule asks for environment variables; container rules
    read the Docker collector's and the sensor's."""
    if rule["collection"] == "docker":
        return event.get("category") == "container"
    if rule["needs"] == "environment":
        return event.get("category") in ("sensor", "container")
    return bool(event.get("audit_id"))


def _name_parents(events):
    """Set parent_exe on each auditd event whose parent's start is among `events`. auditd names no parent."""
    started = {}
    for event in sorted(events, key=lambda e: e["id"]):
        if not event.get("audit_id"):
            continue
        host = event.get("host")
        if not event.get("parent_exe") and (host, event.get("ppid")) in started:
            event["parent_exe"] = started[host, event["ppid"]]
        if event.get("operation") == "Process Executed" and event.get("pid"):
            started[host, event["pid"]] = event.get("exe")


def _restarted(event, events, params):
    """Whether the stopped service started again soon: a restart, an upgrade or a quick reboot."""
    from .rules import _epoch
    return any(e.get("operation") == "Service Started" and e.get("unit") == event.get("unit")
               and e.get("host") == event.get("host") and 0 <= _epoch(e) - _epoch(event) <= params["restart_seconds"]
               for e in events)


def _matches(rule_id, events, params):
    """[(event, matched)] of one rule over events already limited to its scope."""
    out, params = [], _prepare(params)
    for event in events:
        matched, failed = _explain(rule_id, event, params)
        if failed is None and not (event.get("operation") == "Service Stopped"
                                   and _restarted(event, events, params)):
            out.append((event, matched))
    return out


def _parent(event, events):
    """The recorded start of the parent process, if it is among the scanned events. auditd names no parent."""
    if not event.get("ppid"):
        return None
    earlier = [e for e in events if e.get("pid") == event["ppid"] and e.get("host") == event.get("host")
               and e.get("operation") == "Process Executed" and e["id"] < event["id"]]
    return max(earlier, key=lambda e: e["id"], default=None)


def _short(value):
    text = str(value)
    return text if len(text) <= SHOWN else text[:SHOWN - 1] + "…"


def _because(matched):
    return "; ".join(f"{field}={_short(value)} ({meaning})" for field, value, meaning in matched
                     if not meaning.startswith(("not an excepted", "no excepted")))


def _run(rule_id, events, params):
    from .rules import _ascii_fold, _clusters, _filtered, _finding

    rule = BY_ID[rule_id]
    operations = rule["operations"]
    scoped = _filtered([e for e in events if e.get("operation") in operations and _ours(rule, e)], params, TYPES)
    if scoped and "parents" in params:
        _name_parents(events)
    matched, groups = {}, defaultdict(list)
    for event, reasons in _matches(rule_id, scoped, params):
        matched[event["id"]] = reasons
        groups[(event.get("host") or event.get("source") or "unknown host", rule["subject"](event))].append(event)
    findings = []
    # The parent may be any recorded program start, also one this rule does not read.
    started = [e for e in events if e.get("audit_id") and e.get("operation") == "Process Executed"] if groups else []
    for (host, subject), group in groups.items():
        for cluster in _clusters(group, params["window_seconds"], lambda w: True):
            first = cluster[0]
            parent = _parent(first, started)
            started_by = (f" Parent process: {_short(parent.get('exe'))} (event #{parent['id']})." if parent
                          else " Parent process: not recorded." if first.get("ppid") else "")
            findings.append(_finding(
                _ascii_fold(f"{host}|{subject}"), cluster,
                f"{rule['name']}: {_short(subject)} on {host}",
                f"Rule {rule_id} matched event #{first['id']} ({len(cluster)} event(s)). "
                f"Matched: {_because(matched[first['id']])}.{started_by if rule['collection'] == 'host' else ''} "
                f"Why it matters: {rule['rationale']} "
                f"Based on Falco: {rule['falco']}. This shows the behaviour, not that an attack succeeded; "
                f"confirm who did it and whether it was expected."))
    return findings


# --- Stored events ----------------------------------------------------------------------------

_UNIT = re.compile(r"\bunit=([\w@.:\\-]{1,200})")
_COLUMNS = ", ".join(FIELDS) + (", CASE WHEN operation IN ('Service Started','Service Stopped')"
                                " OR category IN ('container','sensor') THEN raw END AS unit_raw")
_OURS = "(audit_id IS NOT NULL OR category IN ('container','sensor'))"


def add_unit(event, raw):
    """What only the raw record names: a service record's unit, and a container's settings."""
    operation = str(event.get("operation"))
    if event.get("category") == "sensor" or operation == "Process Environment":
        try:
            event.update(json.loads(raw or "{}").get("process") or {})
        except (ValueError, AttributeError):
            return
        event["category"] = "sensor"
        return
    if event.get("category") == "container" or operation.startswith("Container ") \
            or operation == "Packet Socket Created":
        try:
            data = json.loads(raw or "{}")
        except ValueError:
            return
        event["category"] = "container"
        event["container"] = data.get("container") or {}
        event.update(data.get("process") or {})
    if event.get("operation") in ("Service Started", "Service Stopped"):
        found = _UNIT.search(raw or "")
        event["unit"] = found[1] if found else None


def add_fields(conn, events):
    """Attach the auditd columns, which detection does not load for other rules, to the scanned events."""
    if not events:
        return
    by_id = {e["id"]: e for e in events}
    low, high = min(e["ts"] for e in events), max(e["ts"] for e in events)
    for row in conn.execute(f"SELECT id, {_COLUMNS} FROM events WHERE ts >= ? AND ts <= ? AND {_OURS}", (low, high)):
        event = by_id.get(row["id"])
        if event is not None:
            event.update(zip(FIELDS, tuple(row)[1:-1]))
            add_unit(event, row["unit_raw"])
    _older_parents(conn, events, low)


def _older_parents(conn, events, low):
    """Name parents that started before the scanned range, such as a server that has run for days."""
    _name_parents(events)
    wanted = {(e.get("source"), e["ppid"]) for e in events
              if e.get("audit_id") and e.get("ppid") and not e.get("parent_exe")
              and e.get("operation") == "Process Executed"}
    if not wanted:
        return
    since = iso(parse_iso(low) - timedelta(days=PARENT_DAYS))
    found = {(row["source"], row["pid"]): row["exe"] for row in conn.execute(
        "SELECT source, pid, exe FROM events WHERE ts >= ? AND ts < ? AND operation = 'Process Executed' ORDER BY ts",
        (since, low))}
    for event in events:
        key = (event.get("source"), event.get("ppid"))
        if key in wanted and key in found:
            event["parent_exe"] = found[key]


def try_rule(conn, rule_id, params, event_ids=(), days=7):
    """What one rule finds in stored auditd events. Read-only: no alert is raised, and a disabled rule can be
    tested. `event_ids` are events that should match: each is reported as matched or with why it did not."""
    sql = (f"SELECT id, ts, source, host, event_type, outcome, user, src_ip, message, synthetic, threat, {_COLUMNS}"
           f" FROM events WHERE {_OURS}")
    events = [dict(r) for r in conn.execute(sql + " AND ts >= ? ORDER BY ts DESC LIMIT ?",
                                            (iso(utcnow() - timedelta(days=days)), TEST_LIMIT))]
    loaded = {e["id"] for e in events}
    wanted = [i for i in dict.fromkeys(event_ids) if i not in loaded]
    if wanted:
        events += [dict(r) for r in conn.execute(f"{sql} AND id IN ({','.join('?' for _ in wanted)})", wanted)]
    for event in events:
        add_unit(event, event.pop("unit_raw"))
    events.sort(key=lambda e: e["id"])
    if events and "parents" in params:
        _older_parents(conn, events, min(e["ts"] for e in events))
    events = [e for e in events if _ours(BY_ID[rule_id], e)]
    ignored = _prepare(params)["ignore_users"]
    scoped = [e for e in events if (e.get("user") or "").lower() not in ignored]
    found = _matches(rule_id, scoped, params)
    shown = lambda e, reasons: {
        "event_id": e["id"], "ts": e["ts"], "source": e["source"], "host": e["host"],
        "matched": {field: _short(value) for field, value, _ in reasons}, "why": _because(reasons)}
    by_id, hits = {e["id"]: e for e in events}, {e["id"]: reasons for e, reasons in found}
    expected = []
    for event_id in dict.fromkeys(event_ids):
        event = by_id.get(event_id)
        if event_id in hits:
            expected.append({"event_id": event_id, "matched": True, "why": _because(hits[event_id])})
        elif event is None:
            expected.append({"event_id": event_id, "matched": False, "why": "not a stored event of this kind"})
        else:
            _, failed = explain(rule_id, event, params)
            if (event.get("user") or "").lower() in ignored:
                failed = "the user is in `ignore_users`"
            expected.append({"event_id": event_id, "matched": False,
                             "why": failed or "the service started again within `restart_seconds`"})
    return {"rule_id": rule_id, "days": days, "events_read": len(events), "truncated": len(loaded) >= TEST_LIMIT,
            "matches": len(found), "shown": [shown(e, r) for e, r in found[-TEST_SHOWN:]][::-1],
            "expected": expected}


# --- Turning on and off -----------------------------------------------------------------------

def describe(rule_id):
    rule = BY_ID[rule_id]
    return {"falco": rule["falco"], "rationale": rule["rationale"], "fields": list(rule["fields"]),
            "needs": rule["needs"], "event_types": list(TYPES), "test_status": TEST_STATUS,
            "collection": rule["collection"], "default": rule["default"]}


def catalogue(collection):
    """Every upstream Falco rule of one collection: the rule that stands for it here, or why none can."""
    out = [{"name": name, "file": file, "rule_id": None, "why": why}
           for name, (kind, file, why) in falco_rules.UNSUPPORTED.items() if kind == collection]
    out += [{"name": name, "file": None, "rule_id": rule["id"], "why": None}
            for rule in RULES if rule["collection"] == collection for name in rule["upstream"]]
    return sorted(out, key=lambda row: row["name"].lower())


def is_on(conn, collection="host"):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (SETTINGS_KEYS[collection],)).fetchone()
    return bool(row) and row["value"] == "on"


def in_lab(conn, rule_id):
    """Whether this rule's collection is on, so the rule takes part in the Noise Lab."""
    return is_on(conn, BY_ID[rule_id]["collection"])


def set_enabled(conn, actor, on, collection="host"):
    """Turn a collection on (adding its rules the first time) or off. Noisy rules are added switched off. Single
    rules are then enabled and disabled like any other rule, through a reviewed change."""
    if type(on) is not bool:
        raise ValueError("enabled must be true or false")
    if collection not in SETTINGS_KEYS:
        raise ValueError("collection must be host or docker")
    now, changed = now_iso(), on != is_on(conn, collection)
    with transaction(conn):
        conn.execute("INSERT INTO settings(key, value, updated_at, updated_by) VALUES (?,?,?,?)"
                     " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at,"
                     " updated_by = excluded.updated_by",
                     (SETTINGS_KEYS[collection], "on" if on else "off", now, actor))
        for rule in RULES:
            if rule["collection"] != collection:
                continue
            row = conn.execute("SELECT version, params, enabled FROM rules WHERE id = ?", (rule["id"],)).fetchone()
            want = on and rule["default"]
            if row is None:
                if on:
                    _insert(conn, rule, actor, now)
            elif changed and bool(row["enabled"]) != want:
                conn.execute("UPDATE rules SET enabled = ?, version = version + 1, updated_at = ?, updated_by = ?"
                             " WHERE id = ?", (int(want), now, actor, rule["id"]))
                _history(conn, rule["id"], row["version"] + 1, want, row["params"], actor, now)
        audit(conn, actor, "runtime_detection", SETTINGS_KEYS[collection], {"enabled": on})


def seed(conn, actor="system"):
    """Add rules that arrived with an update to collections that are already on."""
    on = {collection for collection in SETTINGS_KEYS if is_on(conn, collection)}
    have = {row[0] for row in conn.execute("SELECT id FROM rules")} if on else set()
    for rule in RULES:
        if rule["collection"] in on and rule["id"] not in have:
            _insert(conn, rule, actor, now_iso())


def _insert(conn, rule, actor, now):
    params = json.dumps(rule["params"])
    conn.execute(
        "INSERT INTO rules(id, name, description, severity, enabled, params, version, updated_at, updated_by,"
        " techniques) VALUES (?,?,?,?,?,?,1,?,?,?)",
        (rule["id"], rule["name"], rule["description"], rule["severity"], int(rule["default"]), params, now, actor,
         json.dumps(rule["techniques"])))
    _history(conn, rule["id"], 1, rule["default"], params, actor, now)


def _history(conn, rule_id, version, enabled, params, actor, now):
    conn.execute("INSERT INTO rule_history(rule_id, version, enabled, params, changed_at, changed_by, note)"
                 " VALUES (?,?,?,?,?,?,?)", (rule_id, version, int(enabled), params, now, actor,
                                             "Added with its detection collection" if version == 1 else
                                             "Detection collection turned on" if enabled else
                                             "Detection collection turned off"))


# --- The rest of the Falco rule set -----------------------------------------------------------

for _rule_ in RULES:
    _rule_.update(collection="host", default=True)
from . import falco_rules  # noqa: E402  (it builds on everything above)

for _rule_ in RULES:
    _rule_["upstream"] = falco_rules.COVERED.get(_rule_["id"].removeprefix(PREFIX), [])
RULES += falco_rules.RULES
BY_ID.update({r["id"]: r for r in falco_rules.RULES})
FUNCTIONS = {rule["id"]: (lambda rule_id: lambda events, params: _run(rule_id, events, params))(rule["id"])
             for rule in RULES}
